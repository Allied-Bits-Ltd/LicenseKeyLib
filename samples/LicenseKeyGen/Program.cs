// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using AlliedBits.LicenseKeyLib;
using AlliedBits.LicenseKeyLib.Generation;

const string Usage = """
    LicenseKeyGen: issues a signed licence key from a JSON description.

    Usage:
      LicenseKeyGen (--pfx <file> [--password-env <VAR>] | --cert <file> --key <file> [--password-env <VAR>]
                     | --store <CurrentUser|LocalMachine> --thumbprint <hex>)
                    --eku <oid> --in <licence.json> (--out <key.txt> | --check)
                    [--grouped] [--referenced] [--self-check-root <root.cer>] [--force]

    --cert, --key      PEM files: the signer certificate (with its CA certificates, if any) and its private key
                       (PKCS#8, encrypted PKCS#8, or an unencrypted EC or RSA key). They may be the same file.
    --self-check-root  a root certificate (DER or PEM) that the new key must validate under before it is written.
    --check            runs the generator's checks on the description and the signer without signing, prints every
                       problem's detail code and writes no key. It takes no --self-check-root, which needs a key.
    The licence description must give "seats": -1 unlimited worldwide, 0 unlimited within a country, or a count.

    The PFX or key password is read from the environment variable named by --password-env, or typed without echo;
    for PEM files it is needed only when the key is encrypted. It is never accepted as an argument.
    --out refuses to overwrite a file unless --force is given. --out may not be --in, --pfx, --cert or --key,
    nor a .pfx, .p12, .key, .pem or .json file.
    Exit codes: 0 key written (with --check: no problem found), 1 failure, 2 bad arguments.
    """;

if (args.Length == 0 || args.Contains("--help") || args.Contains("-h") || args.Contains("-?"))
{
    Console.Error.WriteLine(Usage);
    return args.Length == 0 ? 2 : 0;
}

var values = new Dictionary<string, string>(StringComparer.Ordinal);
var flags = new HashSet<string>(StringComparer.Ordinal);
string[] valueOptions = ["--pfx", "--cert", "--key", "--password-env", "--store", "--thumbprint", "--eku", "--in", "--out", "--self-check-root"];
string[] flagOptions = ["--grouped", "--referenced", "--force", "--check"];
for (var i = 0; i < args.Length; i++)
{
    var arg = args[i];
    if (flagOptions.Contains(arg))
    {
        flags.Add(arg);
    }
    else if (valueOptions.Contains(arg) && i + 1 < args.Length && !values.ContainsKey(arg))
    {
        values[arg] = args[++i];
    }
    else
    {
        return BadArguments(DescribeBadArgument(arg, i + 1, valueOptions.Contains(arg)));
    }
}

foreach (var required in new[] { "--eku", "--in" })
{
    if (!values.ContainsKey(required))
    {
        return BadArguments($"Missing {required}.");
    }
}

var checkOnly = flags.Contains("--check");
if (checkOnly == values.ContainsKey("--out"))
{
    return BadArguments("Give one of --out or --check.");
}

if (checkOnly && (flags.Contains("--force") || flags.Contains("--grouped") || values.ContainsKey("--self-check-root")))
{
    // No key is signed, so there is nothing to self-check.
    return BadArguments("--check writes no key and takes no --force, --grouped or --self-check-root.");
}

var usePfx = values.ContainsKey("--pfx");
var usePem = values.ContainsKey("--cert") || values.ContainsKey("--key");
var useStore = values.ContainsKey("--store");
if ((usePfx ? 1 : 0) + (usePem ? 1 : 0) + (useStore ? 1 : 0) != 1)
{
    return BadArguments("Give one of --pfx, --cert with --key, or --store.");
}

if (usePem && !(values.ContainsKey("--cert") && values.ContainsKey("--key")))
{
    return BadArguments("--cert and --key go together.");
}

if (useStore && (!values.ContainsKey("--thumbprint") || values.ContainsKey("--password-env")))
{
    return BadArguments("--store needs --thumbprint and takes no --password-env.");
}

if (!useStore && values.ContainsKey("--thumbprint"))
{
    return BadArguments("--thumbprint belongs to --store.");
}

var outPath = checkOnly ? string.Empty : values["--out"];
if (!checkOnly)
{
    var fullOut = Path.GetFullPath(outPath);
    var pathComparison = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    string[] refusedExtensions = [".pfx", ".p12", ".key", ".pem", ".json"];
    string[] inputOptions = ["--in", "--pfx", "--cert", "--key"];
    if (inputOptions.Any(o => values.TryGetValue(o, out var input) && string.Equals(fullOut, Path.GetFullPath(input), pathComparison))
        || refusedExtensions.Contains(Path.GetExtension(fullOut), StringComparer.OrdinalIgnoreCase))
    {
        Console.Error.WriteLine("--out must not be --in, --pfx, --cert or --key, nor a key, certificate or JSON file (.pfx, .p12, .key, .pem, .json).");
        return 1;
    }

    if (File.Exists(outPath) && !flags.Contains("--force"))
    {
        Console.Error.WriteLine("The output file exists; use --force to overwrite it.");
        return 1;
    }
}

LicenseData data;
try
{
    data = LicenseJson.Read(File.ReadAllText(values["--in"], Encoding.UTF8));
}
catch (LicenseDescriptionException ex)
{
    Console.Error.WriteLine($"Cannot use the licence description: {ex.Message}");
    return 1;
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or FormatException or ArgumentException)
{
    Console.Error.WriteLine($"Cannot read the licence description ({ex.GetType().Name}).");
    return 1;
}

LicenseTrustPolicy? selfCheck = null;
if (values.TryGetValue("--self-check-root", out var rootPath))
{
    try
    {
        var builder = new LicenseTrustPolicyBuilder().RequireSignerEku(values["--eku"]);
        AddRootFile(builder, rootPath);
        selfCheck = builder.Build();
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or CryptographicException)
    {
        Console.Error.WriteLine($"Cannot use the self-check root ({ex.GetType().Name}).");
        return 1;
    }
}

CertificateLicenseSigner signer;
try
{
    if (usePfx)
    {
        var password = ReadPassword(values, "PFX password: ");
        if (password is null)
        {
            return 1;
        }

        signer = CertificateLicenseSigner.FromPkcs12File(values["--pfx"], password);
    }
    else if (usePem)
    {
        try
        {
            signer = CertificateLicenseSigner.FromPemFiles(values["--cert"], values["--key"]);
        }
        catch (ArgumentException ex) when (ex.ParamName == "password")
        {
            // The key is encrypted: only now is the password needed.
            var password = ReadPassword(values, "Key password: ");
            if (password is null)
            {
                return 1;
            }

            signer = CertificateLicenseSigner.FromPemFiles(values["--cert"], values["--key"], password);
        }
    }
    else
    {
        if (!Enum.TryParse<StoreLocation>(values["--store"], ignoreCase: true, out var location)
            || location is not (StoreLocation.CurrentUser or StoreLocation.LocalMachine))
        {
            return BadArguments("--store must be CurrentUser or LocalMachine.");
        }

        signer = CertificateLicenseSigner.FromStore(location, values["--thumbprint"]);
    }
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or CryptographicException)
{
    // Only the exception type and the library's short code: a loader's message could echo more than it should.
    Console.Error.WriteLine($"Cannot load the signer ({ex.GetType().Name}).");
    return 1;
}

using (signer)
{
    try
    {
        var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions
        {
            SignerEku = values["--eku"],
            SignerMode = flags.Contains("--referenced") ? SignerMode.Referenced : SignerMode.Embedded,
            SelfCheckPolicy = selfCheck,
        });

        // The issue date defaults to today's date from the generator, as the library intends.
        if (data.IssueDate == default)
        {
            data = data with { IssueDate = generator.Today };
        }

        if (checkOnly)
        {
            // The detail codes are short and never contain values from the description.
            var check = generator.Validate(data);
            if (check.IsValid)
            {
                Console.WriteLine("Check passed; no key written.");
                return 0;
            }

            Console.Error.WriteLine("Check failed; no key written. Problems:");
            foreach (var error in check.Errors)
            {
                Console.Error.WriteLine($"  {error}");
            }

            return 1;
        }

        var binary = generator.GenerateBinary(data);
        var text = LicenseKeyText.Encode(binary, flags.Contains("--grouped") ? LicenseKeyTextFormat.Grouped : null);
        using (var stream = new FileStream(outPath, flags.Contains("--force") ? FileMode.Create : FileMode.CreateNew, FileAccess.Write))
        using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
        {
            writer.Write(text + Environment.NewLine);
        }

        Console.WriteLine($"Written: {outPath}");
        Console.WriteLine($"Key size: {binary.Length} bytes, {text.Length} characters");
        Console.WriteLine($"Licence ID: {data.LicenseId}");
        return 0;
    }
    catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException)
    {
        // The library's messages are short detail codes and never carry secret data.
        Console.Error.WriteLine(ex is ArgumentException or InvalidOperationException
            ? $"Cannot generate the key: {ex.Message}"
            : $"Cannot write the key ({ex.GetType().Name}).");
        return 1;
    }
}

static string DescribeBadArgument(string arg, int position, bool knownValueOption)
{
    // The text of an unexpected argument is never echoed: it could be a password. Only known option names are shown.
    if (arg == "--password-env")
    {
        return "--password-env needs a variable name, once.";
    }

    if (arg.StartsWith("--password", StringComparison.Ordinal) || arg.StartsWith("-p", StringComparison.Ordinal))
    {
        return "The password is never taken from an argument; use --password-env <VAR> or the prompt.";
    }

    if (knownValueOption)
    {
        return $"{arg} needs a value, once.";
    }

    return $"Unknown or unexpected argument at position {position}.";
}

// A root file holds DER or PEM; PEM text goes to AddRootPem, anything else to AddRoot as DER.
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

static string? ReadPassword(Dictionary<string, string> values, string prompt)
{
    if (values.TryGetValue("--password-env", out var variable))
    {
        var fromEnvironment = Environment.GetEnvironmentVariable(variable);
        if (string.IsNullOrEmpty(fromEnvironment))
        {
            Console.Error.WriteLine($"The environment variable named by --password-env is not set or empty.");
            return null;
        }

        return fromEnvironment;
    }

    if (Console.IsInputRedirected)
    {
        Console.Error.WriteLine("No terminal to prompt on; use --password-env <VAR>.");
        return null;
    }

    Console.Error.Write(prompt);
    var builder = new StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
        {
            break;
        }

        if (key.Key == ConsoleKey.Backspace)
        {
            if (builder.Length > 0)
            {
                builder.Length--;
            }
        }
        else if (!char.IsControl(key.KeyChar))
        {
            builder.Append(key.KeyChar);
        }
    }

    Console.Error.WriteLine();
    return builder.ToString();
}

/// <summary>Reads the licence description: camelCase LicenseData properties, dates as yyyy-MM-dd, custom data as hex.</summary>
internal static class LicenseJson
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
        ReadCommentHandling = JsonCommentHandling.Skip,
    };

    public static LicenseData Read(string json)
    {
        var d = JsonSerializer.Deserialize<Dto>(json, Options) ?? throw new JsonException("empty document");

        // A missing seat count must not silently become 0, which means unlimited seats within a country.
        var seats = d.Seats ?? throw new LicenseDescriptionException(
            "\"seats\" is missing; give -1 (unlimited worldwide), 0 (unlimited within a country) or a count.");
        return new LicenseData
        {
            IsEvaluation = d.IsEvaluation,
            ProductId = d.ProductId,
            LicenseTypeId = d.LicenseTypeId,
            LicenseId = d.LicenseId,
            IssueDate = Date(d.IssueDate) ?? default,
            Seats = seats,
            Features = d.Features,
            LicenseeName = d.LicenseeName ?? string.Empty,
            ExpirationDate = Date(d.ExpirationDate),
            CooldownDays = d.CooldownDays,
            UpdateEligibilityEndDate = Date(d.UpdateEligibilityEndDate),
            EligibleReleaseDateLimit = Date(d.EligibleReleaseDateLimit),
            MinimumMajorVersion = d.MinimumMajorVersion,
            MajorVersionLimit = d.MajorVersionLimit,
            OrderInformation = d.OrderInformation,
            CustomData = d.CustomData is null ? null : Convert.FromHexString(d.CustomData),
        };
    }

    private static DateOnly? Date(string? text) =>
        text is null ? null : DateOnly.ParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture);

    private sealed record Dto
    {
        public bool IsEvaluation { get; init; }

        public int ProductId { get; init; }

        public int LicenseTypeId { get; init; }

        public ulong LicenseId { get; init; }

        public string? IssueDate { get; init; }

        public int? Seats { get; init; }

        public ulong Features { get; init; }

        public string? LicenseeName { get; init; }

        public string? ExpirationDate { get; init; }

        public int? CooldownDays { get; init; }

        public string? UpdateEligibilityEndDate { get; init; }

        public string? EligibleReleaseDateLimit { get; init; }

        public int? MinimumMajorVersion { get; init; }

        public int? MajorVersionLimit { get; init; }

        public string? OrderInformation { get; init; }

        public string? CustomData { get; init; }
    }
}

/// <summary>A licence description that is valid JSON but cannot be used; the message names the problem, never a value.</summary>
internal sealed class LicenseDescriptionException(string message) : Exception(message);
