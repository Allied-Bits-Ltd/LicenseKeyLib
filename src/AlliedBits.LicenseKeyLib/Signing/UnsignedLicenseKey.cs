// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib;

/// <summary>A key whose envelope and body are built but not yet signed: it yields the bytes to sign and assembles the final binary key.</summary>
public sealed class UnsignedLicenseKey
{
    private readonly byte[] _unsigned;
    private readonly byte[] _dataToSign;

    private UnsignedLicenseKey(byte[] unsigned, int signatureLength)
    {
        _unsigned = unsigned;
        _dataToSign = EnvelopeCodec.SignedData(unsigned);
        SignatureLength = signatureLength;
    }

    /// <summary>Gets the bytes to sign: the signature label, the header, the signer section and the body.</summary>
    public ReadOnlyMemory<byte> DataToSign => _dataToSign;

    /// <summary>Gets the length in bytes of the signature that <see cref="Complete"/> expects.</summary>
    public int SignatureLength { get; }

    /// <summary>Builds the envelope and body of a key.</summary>
    /// <param name="data">The licence data; it must satisfy the data rules.</param>
    /// <param name="suite">The signature suite; it must fit the signer certificate's public key.</param>
    /// <param name="mode">Whether the signer is embedded or referenced.</param>
    /// <param name="signerCertificate">The signer certificate; only its public part is read.</param>
    /// <param name="caCertificates">In embedded mode, the CA certificates in order towards the root (never the root); must be empty in referenced mode.</param>
    /// <returns>The unsigned key.</returns>
    /// <exception cref="ArgumentException">A value is refused; the message is a short detail code that never contains values.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="suite"/> or <paramref name="mode"/> is not defined.</exception>
    public static UnsignedLicenseKey Create(
        LicenseData data,
        SignatureSuite suite,
        SignerMode mode,
        X509Certificate2 signerCertificate,
        IReadOnlyList<X509Certificate2>? caCertificates = null)
    {
        ArgumentNullException.ThrowIfNull(data);
        var problem = LicenseDataRules.Check(data);
        if (problem is not null)
        {
            throw new ArgumentException(problem, nameof(data));
        }

        var body = new ArrayBufferWriter<byte>();
        BodyCodec.Write(data, body);
        return Build(body.WrittenSpan, nameof(data), suite, mode, signerCertificate, caCertificates);
    }

    /// <summary>Completes the key with a signature over <see cref="DataToSign"/>.</summary>
    /// <param name="signature">The signature in the suite's format (IEEE P1363 for ECDSA).</param>
    /// <returns>The binary key: header, signer section, body and signature.</returns>
    /// <exception cref="ArgumentException">The signature length differs from <see cref="SignatureLength"/>.</exception>
    public byte[] Complete(ReadOnlySpan<byte> signature)
    {
        if (signature.Length != SignatureLength)
        {
            throw new ArgumentException("signature-length", nameof(signature));
        }

        var result = new byte[_unsigned.Length + signature.Length];
        _unsigned.CopyTo(result, 0);
        signature.CopyTo(result.AsSpan(_unsigned.Length));
        return result;
    }

    /// <summary>Builds the envelope around a body given as bytes, without the data rules (for tests and vectors only).</summary>
    internal static UnsignedLicenseKey FromBody(
        ReadOnlySpan<byte> body,
        SignatureSuite suite,
        SignerMode mode,
        X509Certificate2 signerCertificate,
        IReadOnlyList<X509Certificate2>? caCertificates = null) =>
        Build(body, nameof(body), suite, mode, signerCertificate, caCertificates);

    private static UnsignedLicenseKey Build(
        ReadOnlySpan<byte> body,
        string bodyParamName,
        SignatureSuite suite,
        SignerMode mode,
        X509Certificate2 signerCertificate,
        IReadOnlyList<X509Certificate2>? caCertificates)
    {
        ArgumentNullException.ThrowIfNull(signerCertificate);
        if (!Enum.IsDefined(suite))
        {
            throw new ArgumentOutOfRangeException(nameof(suite));
        }

        if (!Enum.IsDefined(mode))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        var cas = caCertificates ?? [];
        if (mode == SignerMode.Referenced && cas.Count > 0)
        {
            throw new ArgumentException("referenced-with-certificates", nameof(caCertificates));
        }

        if (!SignatureSuites.IsCompatible(suite, signerCertificate, out var reason))
        {
            throw new ArgumentException(reason, nameof(signerCertificate));
        }

        var output = new ArrayBufferWriter<byte>();
        output.Write(FormatConstants.Magic);
        output.Write([FormatConstants.Version1, (byte)mode, (byte)suite]);
        if (mode == SignerMode.Referenced)
        {
            Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(signerCertificate.PublicKey.ExportSubjectPublicKeyInfo(), hash);
            output.Write(hash[..FormatConstants.ReferencedIdLength]);
        }
        else
        {
            if (cas.Count + 1 > FormatConstants.MaxCertificates)
            {
                throw new ArgumentException("certificate-count", nameof(caCertificates));
            }

            output.Write([(byte)(cas.Count + 1)]);
            WriteCertificate(output, signerCertificate, nameof(signerCertificate));
            foreach (var ca in cas)
            {
                ArgumentNullException.ThrowIfNull(ca, nameof(caCertificates));
                WriteCertificate(output, ca, nameof(caCertificates));
            }
        }

        output.Write(body);
        var signatureLength = SuiteAlgorithms.SignatureLength(suite, signerCertificate);
        if (output.WrittenCount + signatureLength > FormatConstants.MaxKeyBytes)
        {
            throw new ArgumentException("too-long", bodyParamName);
        }

        return new UnsignedLicenseKey(output.WrittenSpan.ToArray(), signatureLength);
    }

    private static void WriteCertificate(ArrayBufferWriter<byte> output, X509Certificate2 certificate, string paramName)
    {
        var der = certificate.RawData;
        if (der.Length is 0 or > FormatConstants.MaxCertificateBytes)
        {
            throw new ArgumentException("certificate-length", paramName);
        }

        if (certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData))
        {
            throw new ArgumentException("self-signed-in-key", paramName);
        }

        VarInt.Write(output, (ulong)der.Length);
        output.Write(der);
    }
}
