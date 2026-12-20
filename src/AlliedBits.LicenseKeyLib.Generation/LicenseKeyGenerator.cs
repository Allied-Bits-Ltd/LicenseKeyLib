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
/// contain values from the data. <see cref="Validate"/> runs the same checks without signing and reports the codes.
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
        ArgumentNullException.ThrowIfNull(data);

        // Without a list, the checks throw at the first problem, so they always return a key here.
        var unsigned = Check(data, errors: null, out var normalized)!;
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

    /// <summary>
    /// Runs the checks of <see cref="GenerateBinary"/> (steps 1 to 4: normalization, the signer's EKU, the signer's
    /// validity on the issue date, the data and structure rules) and reports the problems instead of throwing.
    /// </summary>
    /// <param name="data">The licence data; it is not changed.</param>
    /// <returns>
    /// The result: valid when <see cref="GenerateBinary"/> would pass the same checks, otherwise the detail codes it
    /// would refuse with, in check order.
    /// </returns>
    /// <remarks>
    /// <para>
    /// Every failing step that can run is reported, whereas <see cref="GenerateBinary"/> stops at the first: each text
    /// that cannot be normalized (<c>normalization-unavailable</c>), then <c>signer-missing-eku</c>, then
    /// <c>signer-not-valid-at-issue-date</c>, then the first problem of the data and structure rules (one code, such as
    /// <c>out-of-range:seats</c> or <c>certificate-count</c>). When a text cannot be normalized, the data and structure
    /// rules are skipped: they report only their first problem, which on the unnormalized text could be one that
    /// normalization would remove, so a problem such as <c>certificate-count</c> appears only once the texts can be
    /// normalized.
    /// Exceptions from the signer's members propagate, as from <see cref="GenerateBinary"/>.
    /// </para>
    /// <para>
    /// Nothing is signed: the signer's <see cref="ILicenseSigner.Sign"/> is not called, so the self-check (step 6) and the
    /// signature length are not checked. A valid result therefore does not guarantee that <see cref="GenerateBinary"/>
    /// succeeds: the signing provider or the self-check can still refuse.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="data"/> is <see langword="null"/>.</exception>
    public LicenseGenerationValidation Validate(LicenseData data)
    {
        ArgumentNullException.ThrowIfNull(data);
        var errors = new List<string>();
        _ = Check(data, errors, out _);
        return new LicenseGenerationValidation(errors);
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

    // The detail code of a refusal: the message without the " (Parameter '...')" that ArgumentException appends.
    private static string DetailCode(Exception exception)
    {
        var message = exception.Message;
        if (exception is ArgumentException { ParamName: { } paramName })
        {
            var suffix = new ArgumentException(string.Empty, paramName).Message;
            if (suffix.Length > 0 && message.EndsWith(suffix, StringComparison.Ordinal))
            {
                return message[..^suffix.Length].TrimEnd();
            }
        }

        return message;
    }

    // The documented refusals of UnsignedLicenseKey.Create: a plain ArgumentException (detail code) for one of its own
    // parameters. ArgumentNullException, ArgumentOutOfRangeException and anything else propagate, as from GenerateBinary.
    private static bool IsCreateRefusal(ArgumentException exception) =>
        exception.GetType() == typeof(ArgumentException)
        && exception.ParamName is "data" or "signerCertificate" or "caCertificates";

    // Throws the problem when there is no list (GenerateBinary), otherwise records its detail code (Validate).
    private static void Report(Exception? problem, List<string>? errors)
    {
        if (problem is null)
        {
            return;
        }

        if (errors is null)
        {
            throw problem;
        }

        errors.Add(DetailCode(problem));
    }

    // The checks shared by GenerateBinary and Validate, in this order: normalization of each text, the signer's EKU,
    // the signer's validity on the issue date, then the data and structure rules of the core (which report only their
    // first problem). Returns the unsigned key, or null when a problem was recorded.
    private UnsignedLicenseKey? Check(LicenseData data, List<string>? errors, out LicenseData normalized)
    {
        var nameProblem = TryNormalizeText(data.LicenseeName, out var name);
        Report(nameProblem, errors);
        string? order = null;
        ArgumentException? orderProblem = null;
        if (data.OrderInformation is not null)
        {
            orderProblem = TryNormalizeText(data.OrderInformation, out order);
            Report(orderProblem, errors);
        }

        normalized = data with { LicenseeName = name, OrderInformation = order };

        var certificate = _signer.Certificate;
        if (!HasEku(certificate, _options.SignerEku))
        {
            Report(new InvalidOperationException("signer-missing-eku"), errors);
        }

        if (!ValidOnExactly(certificate, normalized.IssueDate))
        {
            Report(new InvalidOperationException("signer-not-valid-at-issue-date"), errors);
        }

        // The rules would judge unnormalized text and could report a problem that normalization removes.
        if (nameProblem is not null || orderProblem is not null)
        {
            return null;
        }

        // Read from the signer outside the try: whatever its getters throw propagates and is never taken for a code.
        var suite = _signer.Suite;
        var caCertificates = _options.SignerMode == SignerMode.Embedded ? _signer.CaCertificates : null;
        UnsignedLicenseKey unsigned;
        try
        {
            unsigned = UnsignedLicenseKey.Create(normalized, suite, _options.SignerMode, certificate, caCertificates);
        }
        catch (ArgumentException ex) when (errors is not null && IsCreateRefusal(ex))
        {
            errors.Add(DetailCode(ex));
            return null;
        }

        return errors is { Count: > 0 } ? null : unsigned;
    }

    private string NormalizeText(string text)
    {
        var problem = TryNormalizeText(text, out var result);
        if (problem is not null)
        {
            throw problem;
        }

        return result;
    }

    private ArgumentException? TryNormalizeText(string text, out string result)
    {
        result = text;
        if (!_canNormalize)
        {
            return text.Any(c => c > 0x7F) ? new ArgumentException("normalization-unavailable", nameof(text)) : null;
        }

        try
        {
            result = text.Normalize(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            // Not well-formed UTF-16: the data rules report it.
        }

        return null;
    }
}
