// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib;

/// <summary>
/// Validates licence keys against a <see cref="LicenseTrustPolicy"/> (design §7.2). It never throws for any input:
/// every problem is reported as a <see cref="LicenseValidationResult"/>. Immutable and thread-safe.
/// </summary>
public sealed class LicenseKeyValidator
{
    private readonly LicenseTrustPolicy _policy;

    /// <summary>Initializes a new instance of the <see cref="LicenseKeyValidator"/> class.</summary>
    /// <param name="policy">The trust policy the product compiles in.</param>
    /// <exception cref="ArgumentNullException"><paramref name="policy"/> is <see langword="null"/>.</exception>
    public LicenseKeyValidator(LicenseTrustPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        _policy = policy;
    }

    /// <summary>Validates a key given as text (Crockford Base32 with a check symbol).</summary>
    /// <param name="text">The key text, as typed or pasted; untrusted.</param>
    /// <returns>The result; <see cref="LicenseValidationStatus.Corrupted"/> when the text cannot be decoded.</returns>
    public LicenseValidationResult Validate(ReadOnlySpan<char> text)
    {
        if (!LicenseKeyText.TryDecode(text, out var key, out var error))
        {
            return LicenseValidationResult.Failure(LicenseValidationStatus.Corrupted, error);
        }

        return ValidateKey(key);
    }

    /// <summary>Validates a binary key.</summary>
    /// <param name="key">The key bytes; untrusted.</param>
    /// <returns>The result.</returns>
    public LicenseValidationResult ValidateBinary(ReadOnlySpan<byte> key)
    {
        if (key.Length > FormatConstants.MaxKeyBytes)
        {
            return LicenseValidationResult.Failure(LicenseValidationStatus.Malformed, "too-long");
        }

        return ValidateKey(key.ToArray());
    }

    // Steps 2 to 8 of design §7.2; the first failure wins.
    private LicenseValidationResult ValidateKey(byte[] key)
    {
        if (!EnvelopeCodec.TryReadHeader(key, out var header, out var error))
        {
            return LicenseValidationResult.Failure(error);
        }

        var suite = (SignatureSuite)header.SuiteId;
        if (!_policy.AllowedSuites.Contains(suite))
        {
            return LicenseValidationResult.Failure(
                LicenseValidationStatus.UnsupportedAlgorithm,
                "suite-not-allowed-" + header.SuiteId.ToString(CultureInfo.InvariantCulture));
        }

        return header.Mode == SignerMode.Embedded
            ? ValidateEmbedded(key, header, suite)
            : ValidateReferenced(key, header, suite);
    }

    private LicenseValidationResult ValidateEmbedded(byte[] key, EnvelopeHeader header, SignatureSuite suite)
    {
        var certificates = new List<X509Certificate2>(header.Certificates.Count);
        try
        {
            foreach (var der in header.Certificates)
            {
                var certificate = TryLoad(der.Span);
                if (certificate is null)
                {
                    return LicenseValidationResult.Failure(LicenseValidationStatus.Malformed, "bad-certificate");
                }

                certificates.Add(certificate);
            }

            foreach (var certificate in certificates)
            {
                if (certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData))
                {
                    return LicenseValidationResult.Failure(LicenseValidationStatus.Malformed, "self-signed-in-key");
                }
            }

            var signer = certificates[0];
            if (!IsCompatible(suite, signer, out var reason))
            {
                return LicenseValidationResult.Failure(LicenseValidationStatus.UnsupportedAlgorithm, reason);
            }

            if (CheckSignature(key, header.BodyStart, suite, signer, out var signatureLength) is { } problem)
            {
                return LicenseValidationResult.Failure(problem);
            }

            return Finish(key, header.BodyStart, signatureLength, suite, SignerMode.Embedded, signer, certificates.GetRange(1, certificates.Count - 1));
        }
        finally
        {
            DisposeAll(certificates);
        }
    }

    // A referenced ID only selects candidates: each compatible one is tried in policy order, and the first whose
    // signature verifies is the signer.
    private LicenseValidationResult ValidateReferenced(byte[] key, EnvelopeHeader header, SignatureSuite suite)
    {
        var candidates = _policy.FindReferencedSigners(header.ReferencedId.Span);
        if (candidates.Count == 0)
        {
            return LicenseValidationResult.Failure(LicenseValidationStatus.SignerNotFound, "referenced-signer-unknown");
        }

        string? mismatch = null;
        var anyCompatible = false;
        var anySignatureChecked = false;
        foreach (var (signerDer, caDers) in candidates)
        {
            using var signer = TryLoad(signerDer.Span);
            if (signer is null)
            {
                continue;
            }

            if (!IsCompatible(suite, signer, out var reason))
            {
                mismatch ??= reason;
                continue;
            }

            anyCompatible = true;
            if (CheckSignature(key, header.BodyStart, suite, signer, out var signatureLength) is { } problem)
            {
                anySignatureChecked |= problem.Status == LicenseValidationStatus.SignatureInvalid;
                continue;
            }

            var cas = new List<X509Certificate2>(caDers.Count);
            try
            {
                foreach (var der in caDers)
                {
                    // Policy certificates were loaded when the policy was built; one that no longer loads cannot help the chain.
                    if (TryLoad(der.Span) is { } ca)
                    {
                        cas.Add(ca);
                    }
                }

                return Finish(key, header.BodyStart, signatureLength, suite, SignerMode.Referenced, signer, cas);
            }
            finally
            {
                DisposeAll(cas);
            }
        }

        if (!anyCompatible)
        {
            return LicenseValidationResult.Failure(LicenseValidationStatus.UnsupportedAlgorithm, mismatch ?? "key-mismatch");
        }

        return anySignatureChecked
            ? LicenseValidationResult.Failure(LicenseValidationStatus.SignatureInvalid, "signature")
            : LicenseValidationResult.Failure(LicenseValidationStatus.Malformed, "truncated");
    }

    // Steps 5 to 8, once the signature verified with the signer's key.
    private LicenseValidationResult Finish(
        byte[] key,
        int bodyStart,
        int signatureLength,
        SignatureSuite suite,
        SignerMode mode,
        X509Certificate2 signer,
        IReadOnlyList<X509Certificate2> extraCertificates)
    {
        var thumbprint = signer.GetCertHashString(HashAlgorithmName.SHA256);
        if (!BodyCodec.TryRead(key.AsSpan(bodyStart, key.Length - bodyStart - signatureLength), out var data, out var error))
        {
            return LicenseValidationResult.Failure(error, signerThumbprint: thumbprint);
        }

        var licenseId = data.LicenseId;
        ChainResult chain = default;
        try
        {
            if (!ChainValidator.TryValidate(signer, extraCertificates, _policy, data.IssueDate, out chain, out error))
            {
                return LicenseValidationResult.Failure(error, licenseId, thumbprint);
            }

            if (IsDistrusted(chain.Chain, data.IssueDate, licenseId))
            {
                return LicenseValidationResult.Failure(LicenseValidationStatus.SignerDistrusted, "distrusted", licenseId, thumbprint);
            }

            if (_policy.RevokedLicenseIds.Contains(licenseId))
            {
                return LicenseValidationResult.Failure(LicenseValidationStatus.Revoked, "revoked", licenseId, thumbprint);
            }

            var license = new AuthenticLicense(
                data,
                suite,
                mode,
                signer.Subject,
                thumbprint,
                chain.Chain[^1].GetCertHashString(HashAlgorithmName.SHA256));
            return LicenseValidationResult.Authentic(license);
        }
        // Validate never throws: a platform that refuses a certificate or an operation in its own way is a failed chain.
        catch (Exception e) when (e is CryptographicException or ArgumentException or PlatformNotSupportedException)
        {
            return LicenseValidationResult.Failure(LicenseValidationStatus.ChainUntrusted, "no-chain", licenseId, thumbprint);
        }
        finally
        {
            if (chain.Chain is not null)
            {
                foreach (var certificate in chain.Chain)
                {
                    certificate.Dispose();
                }
            }
        }
    }

    // Any certificate of the chain (signer to root) whose SPKI hash is listed, unless the entry spares this licence.
    private bool IsDistrusted(IReadOnlyList<X509Certificate2> chain, DateOnly issueDate, ulong licenseId)
    {
        if (_policy.Distrusted.Count == 0)
        {
            return false;
        }

        foreach (var certificate in chain)
        {
            var spki = LicenseTrustPolicy.ComputeSpkiSha256(certificate);
            foreach (var entry in _policy.Distrusted)
            {
                if (entry.SpkiSha256.Span.SequenceEqual(spki) && entry.Refuses(issueDate, licenseId))
                {
                    return true;
                }
            }
        }

        return false;
    }

    // Step 4: the signature is the last L bytes and covers label ‖ everything before it.
    private static CodecError? CheckSignature(byte[] key, int bodyStart, SignatureSuite suite, X509Certificate2 signer, out int signatureLength)
    {
        signatureLength = SuiteAlgorithms.SignatureLength(suite, signer);
        if (key.Length - bodyStart < signatureLength)
        {
            return new CodecError(LicenseValidationStatus.Malformed, "truncated");
        }

        try
        {
            var signed = EnvelopeCodec.SignedData(key.AsSpan(0, key.Length - signatureLength));
            if (SuiteAlgorithms.Verify(suite, signer, signed, key.AsSpan(key.Length - signatureLength)))
            {
                return null;
            }
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            // Reported as an invalid signature below. Some platforms (macOS) refuse a key or padding they cannot
            // handle with PlatformNotSupportedException; that must fail closed, never escape.
        }

        return new CodecError(LicenseValidationStatus.SignatureInvalid, "signature");
    }

    private static bool IsCompatible(SignatureSuite suite, X509Certificate2 signer, out string reason)
    {
        try
        {
            if (SignatureSuites.IsCompatible(suite, signer, out var problem))
            {
                reason = string.Empty;
                return true;
            }

            reason = problem;
            return false;
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            // A platform that cannot load the key (PlatformNotSupportedException on macOS) fails closed.
            reason = "key-mismatch";
            return false;
        }
    }

    // Loads one certificate, or returns null when the bytes are refused. The loaded certificate's RawData must equal
    // the embedded bytes exactly, which refuses PEM, trailing bytes and anything the loader re-encodes.
    // The loader parses some fields lazily, and on Windows a malformed extension (an empty OID) surfaces as an
    // ArgumentException on first access. Every field the later steps read is therefore parsed here, where both
    // exception types mean "not a usable certificate"; later accesses re-read the same bytes and cannot fail.
    private static X509Certificate2? TryLoad(ReadOnlySpan<byte> der)
    {
        X509Certificate2? certificate = null;
        try
        {
            certificate = X509CertificateLoader.LoadCertificate(der);
            if (!certificate.RawData.AsSpan().SequenceEqual(der))
            {
                return null;
            }

            _ = certificate.Subject;
            _ = certificate.SubjectName.RawData;
            _ = certificate.IssuerName.RawData;
            _ = certificate.NotBefore;
            _ = certificate.NotAfter;
            _ = certificate.PublicKey.ExportSubjectPublicKeyInfo();
            foreach (var extension in certificate.Extensions)
            {
                _ = extension.Oid?.Value;
            }

            var result = certificate;
            certificate = null;
            return result;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            return null;
        }
        finally
        {
            certificate?.Dispose();
        }
    }

    private static void DisposeAll(List<X509Certificate2> certificates)
    {
        foreach (var certificate in certificates)
        {
            certificate.Dispose();
        }

        certificates.Clear();
    }
}
