// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace AlliedBits.LicenseKeyLib.Generation;

/// <summary>
/// Turns <see cref="LicenseData"/> into a signed licence key through an <see cref="ILicenseSigner"/>.
/// </summary>
/// <remarks>
/// The generator does not own the signer and never disposes it. An instance is not thread-safe, because signers
/// may not be; use one generator per thread or serialize the calls.
/// Refusals: a problem with the data is an <see cref="ArgumentException"/> whose message is a short detail code
/// (every code of the licence data rules, and <c>normalization-unavailable</c>); a problem with the signer or the
/// result is an <see cref="InvalidOperationException"/> (<c>signer-missing-eku</c>,
/// <c>signer-not-valid-at-issue-date</c>, <c>self-check-failed:&lt;Status&gt;:&lt;Detail&gt;</c>). Messages never
/// contain values from the data.
/// </remarks>
public sealed class LicenseKeyGenerator
{
    private static readonly bool RuntimeCanNormalize = ProbeNormalization();

    private readonly ILicenseSigner _signer;
    private readonly LicenseKeyGeneratorOptions _options;
    private readonly bool _canNormalize;

    /// <summary>Initializes a generator.</summary>
    /// <param name="signer">The signer; the generator does not take ownership.</param>
    /// <param name="options">The settings.</param>
    /// <exception cref="ArgumentNullException"><paramref name="signer"/> or <paramref name="options"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><see cref="LicenseKeyGeneratorOptions.SignerEku"/> is not a dotted-decimal OID (<c>bad-oid</c>).</exception>
    /// <exception cref="ArgumentOutOfRangeException"><see cref="LicenseKeyGeneratorOptions.SignerMode"/> is not defined.</exception>
    public LicenseKeyGenerator(ILicenseSigner signer, LicenseKeyGeneratorOptions options)
        : this(signer, options, RuntimeCanNormalize)
    {
    }

    internal LicenseKeyGenerator(ILicenseSigner signer, LicenseKeyGeneratorOptions options, bool canNormalize)
    {
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.TimeProvider, nameof(options));
        if (!IsValidOid(options.SignerEku))
        {
            throw new ArgumentException("bad-oid", nameof(options));
        }

        if (!Enum.IsDefined(options.SignerMode))
        {
            throw new ArgumentOutOfRangeException(nameof(options));
        }

        _signer = signer;
        _options = options;
        _canNormalize = canNormalize;
    }

    /// <summary>Gets today's local date from the options' time provider: the usual issue date for the data to generate.</summary>
    public DateOnly Today => DateOnly.FromDateTime(_options.TimeProvider.GetLocalNow().DateTime);

    /// <summary>Puts the licensee name and the order information into Unicode normalization form C.</summary>
    /// <param name="data">The data; it is not changed.</param>
    /// <returns>A copy with normalized texts. Text that is not well-formed UTF-16 is left as it is, and the data rules refuse it later.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The runtime cannot normalize and a text has non-ASCII characters (<c>normalization-unavailable</c>).</exception>
    public LicenseData Normalize(LicenseData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var name = NormalizeText(data.LicenseeName);
        var order = data.OrderInformation is null ? null : NormalizeText(data.OrderInformation);
        return data with { LicenseeName = name, OrderInformation = order };
    }

    /// <summary>Generates a key in text form.</summary>
    /// <param name="data">The licence data.</param>
    /// <param name="format">The text layout; <see langword="null"/> for a single line.</param>
    /// <returns>The key text.</returns>
    /// <exception cref="ArgumentException">The data is refused; see <see cref="GenerateBinary"/>.</exception>
    /// <exception cref="InvalidOperationException">The signer or the self-check refuses; see <see cref="GenerateBinary"/>.</exception>
    public string Generate(LicenseData data, LicenseKeyTextFormat? format = null) =>
        LicenseKeyText.Encode(GenerateBinary(data), format);

    /// <summary>Generates a binary key: normalizes the data, checks the signer, signs, and optionally validates the result.</summary>
    /// <param name="data">The licence data.</param>
    /// <returns>The binary key.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The data breaks a rule, or the signer does not fit the data (the message is the detail code).</exception>
    /// <exception cref="InvalidOperationException">The signer lacks the EKU or is not valid on the issue date, or the self-check fails.</exception>
    public byte[] GenerateBinary(LicenseData data)
    {
        var normalized = Normalize(data);
        var certificate = _signer.Certificate;
        if (!HasEku(certificate, _options.SignerEku))
        {
            throw new InvalidOperationException("signer-missing-eku");
        }

        if (!ValidOnExactly(certificate, normalized.IssueDate))
        {
            throw new InvalidOperationException("signer-not-valid-at-issue-date");
        }

        var unsigned = UnsignedLicenseKey.Create(
            normalized,
            _signer.Suite,
            _options.SignerMode,
            certificate,
            _options.SignerMode == SignerMode.Embedded ? _signer.CaCertificates : null);
        var key = unsigned.Complete(_signer.Sign(unsigned.DataToSign.Span));

        if (_options.SelfCheckPolicy is { } policy)
        {
            var result = new LicenseKeyValidator(policy).ValidateBinary(key);
            if (!result.IsAuthentic)
            {
                throw new InvalidOperationException(
                    "self-check-failed:" + result.Status.ToString() + ":" + result.Detail);
            }

            // Defensive: unreachable unless the core codec is asymmetric (reads back other data than it wrote).
            if (result.License is null || !result.License.Data.Equals(normalized))
            {
                throw new InvalidOperationException(
                    "self-check-failed:" + result.Status.ToString() + ":data-mismatch");
            }
        }

        return key;
    }

    private static bool ProbeNormalization()
    {
        try
        {
            return !"e\u0301".IsNormalized(NormalizationForm.FormC);
        }
        catch (Exception ex) when (ex is ArgumentException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    private static bool HasEku(X509Certificate2 certificate, string oid)
    {
        foreach (var extension in certificate.Extensions)
        {
            if (extension is X509EnhancedKeyUsageExtension eku)
            {
                foreach (var usage in eku.EnhancedKeyUsages)
                {
                    if (usage.Value == oid)
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static bool ValidOnExactly(X509Certificate2 certificate, DateOnly issueDate)
    {
        var notBefore = DateOnly.FromDateTime(certificate.NotBefore.ToUniversalTime());
        var notAfter = DateOnly.FromDateTime(certificate.NotAfter.ToUniversalTime());
        return notBefore <= issueDate && issueDate <= notAfter;
    }

    // The same rule as LicenseTrustPolicyBuilder.RequireSignerEku (IsValidOid); keep the two in step.
    private static bool IsValidOid(string? oid)
    {
        if (oid is null)
        {
            return false;
        }

        var arcs = oid.Split('.');
        if (arcs.Length < 2)
        {
            return false;
        }

        foreach (var arc in arcs)
        {
            if (arc.Length == 0 || (arc.Length > 1 && arc[0] == '0') || !arc.All(char.IsAsciiDigit))
            {
                return false;
            }
        }

        return arcs[0] is "0" or "1" or "2";
    }

    private string NormalizeText(string text)
    {
        if (!_canNormalize)
        {
            if (text.Any(c => c > 0x7F))
            {
                throw new ArgumentException("normalization-unavailable", nameof(text));
            }

            return text;
        }

        try
        {
            return text.Normalize(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            // Not well-formed UTF-16: the data rules report it.
            return text;
        }
    }
}
