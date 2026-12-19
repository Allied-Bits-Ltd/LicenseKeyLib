// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using AlliedBits.LicenseKeyLib;

const string Usage = """
    LicenseKeyCheck: checks a licence key against pinned root certificates.

    Usage:
      LicenseKeyCheck --root <root.cer>... --eku <oid> --key <key.txt>
                      [--product <id> --major <n> --release <yyyy-mm-dd>]
                      [--signer <signer.cer> [--ca <ca.cer>...]]

    --root     a root certificate (DER or PEM) to pin; repeat for more roots. Loading it from a file is a sample
               convenience: a real product compiles the root in (AddRoot or AddRootPem with a constant) and never loads
               it from a file that an operator or attacker could replace.
    --signer   the signer certificate, only for keys made with --referenced; --ca adds its CA certificates
    The evaluation needs all of --product, --major and --release.
    Exit codes: 0 Authentic, 1 anything else, 2 bad arguments.
    """;

if (args.Length == 0 || args.Contains("--help") || args.Contains("-h") || args.Contains("-?"))
{
    Console.Error.WriteLine(Usage);
    return args.Length == 0 ? 2 : 0;
}

var roots = new List<string>();
var cas = new List<string>();
var values = new Dictionary<string, string>(StringComparer.Ordinal);
string[] valueOptions = ["--eku", "--key", "--product", "--major", "--release", "--signer"];
string[] knownOptions = ["--root", "--ca", .. valueOptions];
for (var i = 0; i < args.Length; i++)
{
    var arg = args[i];
    if (i + 1 >= args.Length)
    {
        return BadArguments(knownOptions.Contains(arg)
            ? $"{arg} needs a value."
            : $"Unknown or unexpected argument at position {i + 1}.");
    }

    if (arg == "--root")
    {
        roots.Add(args[++i]);
    }
    else if (arg == "--ca")
    {
        cas.Add(args[++i]);
    }
    else if (valueOptions.Contains(arg) && !values.ContainsKey(arg))
    {
        values[arg] = args[++i];
    }
    else
    {
        return BadArguments(knownOptions.Contains(arg)
            ? $"{arg} is given more than once."
            : $"Unknown or unexpected argument at position {i + 1}.");
    }
}

if (roots.Count == 0 || !values.TryGetValue("--eku", out var eku) || !values.TryGetValue("--key", out var keyPath))
{
    return BadArguments("--root, --eku and --key are required.");
}

if (cas.Count > 0 && !values.ContainsKey("--signer"))
{
    return BadArguments("--ca needs --signer.");
}

var contextGiven = 0;
foreach (var name in (string[])["--product", "--major", "--release"])
{
    contextGiven += values.ContainsKey(name) ? 1 : 0;
}
if (contextGiven is not (0 or 3))
{
    return BadArguments("--product, --major and --release go together.");
}

LicenseEvaluationContext? context = null;
if (contextGiven == 3)
{
    if (!int.TryParse(values["--product"], NumberStyles.None, CultureInfo.InvariantCulture, out var product)
        || !int.TryParse(values["--major"], NumberStyles.None, CultureInfo.InvariantCulture, out var major)
        || !DateOnly.TryParseExact(values["--release"], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var release))
    {
        return BadArguments("--product and --major are numbers, --release is yyyy-mm-dd.");
    }

    context = new LicenseEvaluationContext { ProductId = product, MajorVersion = major, ReleaseDate = release };
}

LicenseKeyValidator validator;
try
{
    var builder = new LicenseTrustPolicyBuilder().RequireSignerEku(eku);
    foreach (var root in roots)
    {
        AddRootFile(builder, root);
    }

    if (values.TryGetValue("--signer", out var signerPath))
    {
        var caCertificates = cas.Select(path => X509CertificateLoader.LoadCertificateFromFile(path)).ToArray();
        builder.AddReferencedSigner(X509CertificateLoader.LoadCertificateFromFile(signerPath), caCertificates);
    }

    validator = new LicenseKeyValidator(builder.Build());
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or CryptographicException)
{
    Console.Error.WriteLine($"Cannot set up the trust policy ({ex.GetType().Name}).");
    return 1;
}

string keyText;
try
{
    keyText = File.ReadAllText(keyPath);
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine($"Cannot read the key file ({ex.GetType().Name}).");
    return 1;
}

var result = validator.Validate(keyText);
Console.WriteLine($"Status: {result.Status}");
Console.WriteLine(result.Detail.Length == 0 ? "Detail: (none)" : $"Detail: {result.Detail}");
if (!result.IsAuthentic || result.License is not { } license)
{
    return 1;
}

var d = license.Data;
Console.WriteLine($"Licensee: {d.LicenseeName}");
Console.WriteLine($"Licence ID: {d.LicenseId}");
Console.WriteLine($"Product ID: {d.ProductId}, licence type: {d.LicenseTypeId}, evaluation: {d.IsEvaluation}");
Console.WriteLine($"Seats: {d.Seats}, features: 0x{d.Features:X}");
Console.WriteLine($"Issued: {Show(d.IssueDate)}, expires: {Show(d.ExpirationDate)}, cooldown days: {ShowNumber(d.CooldownDays)}");
Console.WriteLine($"Updates until: {Show(d.UpdateEligibilityEndDate)}, release date limit: {Show(d.EligibleReleaseDateLimit)}");
Console.WriteLine($"Major versions: {ShowNumber(d.MinimumMajorVersion)} to {ShowNumber(d.MajorVersionLimit)}");
Console.WriteLine($"Order information: {d.OrderInformation ?? "(none)"}");
Console.WriteLine(d.CustomData is { } custom ? $"Custom data: {Convert.ToHexString(custom.Span)}" : "Custom data: (none)");
Console.WriteLine($"Signer: {license.SignerSubject} ({license.SignerMode}, {license.Suite})");

if (context is not null)
{
    var e = LicenseEvaluator.Evaluate(license, context);
    Console.WriteLine("Evaluation:");
    Console.WriteLine($"  Can run: {e.CanRun}");
    Console.WriteLine($"  Product matches: {e.ProductMatches}");
    Console.WriteLine($"  Term: {e.Term}, days left: {ShowNumber(e.DaysLeft)}, grace period ends: {Show(e.GracePeriodLastDay)}");
    Console.WriteLine($"  Version covered: {e.IsVersionCovered} ({e.VersionFailures}), update eligible: {e.IsUpdateEligible}");
    Console.WriteLine($"  Clock behind: {e.ClockBehind}, effective today: {Show(e.EffectiveToday)}");
}

return 0;

// --root takes DER or PEM: PEM text goes to AddRootPem, anything else to AddRoot as DER.
static void AddRootFile(LicenseTrustPolicyBuilder builder, string path)
{
    var bytes = File.ReadAllBytes(path);

    // Editors such as Notepad save "UTF-8 with BOM"; the byte-order mark would hide a PEM block from TryFind.
    var text = Encoding.UTF8.GetString(bytes).TrimStart('\uFEFF');
    if (PemEncoding.TryFind(text, out _))
    {
        builder.AddRootPem(text);
    }
    else
    {
        builder.AddRoot(bytes);
    }
}

static int BadArguments(string message)
{
    Console.Error.WriteLine(message);
    Console.Error.WriteLine();
    Console.Error.WriteLine(Usage);
    return 2;
}

static string Show(DateOnly? date) => date is { } value ? value.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : "(none)";

static string ShowNumber(int? number) => number is { } value ? value.ToString(CultureInfo.InvariantCulture) : "(none)";
