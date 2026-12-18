// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

#pragma warning disable CA5394 // Random is fine here: the mutations are deliberately reproducible from a seed, nothing is secret.

using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using AlliedBits.LicenseKeyLib;
using AlliedBits.LicenseKeyLib.Fuzz;
using AlliedBits.LicenseKeyLib.Tests.Support;
using AlliedBits.LicenseKeyLib.Tests.Vectors;

const string Usage = """
    AlliedBits.LicenseKeyLib mutation fuzzer

    Mutates valid licence keys and checks that the validator never throws and never reports Authentic for bytes
    that are not one of the seed keys. Nothing is written to disk.

    Usage: dotnet run --project tests/AlliedBits.LicenseKeyLib.Fuzz -c Release -- [--seconds N] [--seed N]

      --seconds N   how long to run (default 60)
      --seed N      seed of the random generator (default: random, printed at the start); with the same seed the
                    vector seeds and the mutation sequence repeat
      --help        this text

    Seeds: the Authentic keys of testvectors/v1 (and later vector folders) with the policies their vectors.json
    describes, plus keys of a few fresh test PKIs (embedded and referenced signers, with intermediates).
    Mutations: bit flip, byte set, insert, delete, truncate, splice of two keys, edit of a varint, swap of an
    embedded certificate with another key's. Every mutant is validated as binary, every 10th also as text.
    Exit code 0 when no failure was found; on a failure the seed, the mutation and the mutant (hex) are printed and
    the exit code is 1.
    """;

var seconds = 60;
var seed = Random.Shared.Next();
for (var i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--help" or "-h" or "-?":
            Console.WriteLine(Usage);
            return 0;
        case "--seconds" when i + 1 < args.Length && int.TryParse(args[i + 1], NumberStyles.None, CultureInfo.InvariantCulture, out var s) && s > 0:
            seconds = s;
            i++;
            break;
        case "--seed" when i + 1 < args.Length && int.TryParse(args[i + 1], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n):
            seed = n;
            i++;
            break;
        default:
            Console.Error.WriteLine("Unknown or incomplete argument: " + args[i]);
            Console.Error.WriteLine(Usage);
            return 2;
    }
}

Console.WriteLine($"seed {seed}, {seconds} s");
var random = new Random(seed);
var pkis = new List<TestPki>();
var seeds = new List<FuzzSeed>();
try
{
    LoadVectorSeeds(seeds);
    CreateFreshSeeds(seeds, pkis);
    foreach (var s in seeds.Where(s => s.MustBeAuthentic))
    {
        var check = s.Validator.ValidateBinary(s.Key);
        if (!check.IsAuthentic)
        {
            Console.Error.WriteLine($"Seed '{s.Name}' is not Authentic under its policy: {check}");
            return 2;
        }
    }

    Console.WriteLine($"{seeds.Count} seed keys ({seeds.Count(s => s.MustBeAuthentic)} authentic)");
    return Run(seeds, random, seed, seconds);
}
finally
{
    foreach (var pki in pkis)
    {
        pki.Dispose();
    }
}

static int Run(List<FuzzSeed> seeds, Random random, int seed, int seconds)
{
    var known = seeds.Select(s => s.Key).ToList();
    var statuses = new SortedDictionary<string, long>(StringComparer.Ordinal);
    var start = Stopwatch.GetTimestamp();
    long iterations = 0;
    while (Stopwatch.GetElapsedTime(start).TotalSeconds < seconds)
    {
        iterations++;
        var source = seeds[random.Next(seeds.Count)];
        var steps = new List<string>();
        var mutant = Mutator.Mutate(source.Key, seeds, random, steps);
        var mutation = string.Join(" + ", steps);
        var asText = iterations % 10 == 0;
        try
        {
            var binary = source.Validator.ValidateBinary(mutant);
            Count(statuses, "binary " + binary.Status);
            if (binary.IsAuthentic && !known.Any(k => k.AsSpan().SequenceEqual(mutant)))
            {
                return Fail(source, seed, iterations, mutation, mutant, "Authentic result for bytes that are not a seed key (binary)");
            }

            if (asText)
            {
                var format = random.Next(3) switch
                {
                    0 => LicenseKeyTextFormat.SingleLine,
                    1 => LicenseKeyTextFormat.Grouped,
                    _ => new LicenseKeyTextFormat { LineWidth = random.Next(0, 120) },
                };
                var text = LicenseKeyText.Encode(mutant, format);
                var textual = source.Validator.Validate(text);
                Count(statuses, "text   " + textual.Status);
                if (textual.IsAuthentic && !known.Any(k => k.AsSpan().SequenceEqual(mutant)))
                {
                    return Fail(source, seed, iterations, mutation, mutant, "Authentic result for bytes that are not a seed key (text)");
                }
            }
        }
#pragma warning disable CA1031 // Any exception is a finding.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return Fail(source, seed, iterations, mutation, mutant, "exception " + ex.GetType().FullName + ": " + ex.Message + Environment.NewLine + ex.StackTrace);
        }
    }

    Console.WriteLine($"iterations: {iterations} in {Stopwatch.GetElapsedTime(start).TotalSeconds:F1} s");
    Console.WriteLine("statuses seen:");
    foreach (var (status, count) in statuses)
    {
        Console.WriteLine($"  {status,-40} {count}");
    }

    Console.WriteLine("0 failures");
    return 0;
}

static void Count(SortedDictionary<string, long> statuses, string key) =>
    statuses[key] = statuses.GetValueOrDefault(key) + 1;

static int Fail(FuzzSeed source, int seed, long iteration, string mutation, byte[] mutant, string what)
{
    Console.WriteLine("FAILURE: " + what);
    Console.WriteLine($"seed: {seed}, iteration: {iteration}");
    Console.WriteLine($"mutated key: {source.Name}");
    Console.WriteLine($"mutation: {mutation}");
    Console.WriteLine("policy roots (hex DER, public): " + source.RootsHex);
    Console.WriteLine("original key (hex): " + Convert.ToHexString(source.Key));
    Console.WriteLine("mutant (hex): " + Convert.ToHexString(mutant));
    Console.WriteLine("1 failure");
    return 1;
}

static void LoadVectorSeeds(List<FuzzSeed> seeds)
{
    foreach (var set in VectorFolder.LoadAll())
    {
        foreach (var vector in set.File.Keys)
        {
            var text = File.ReadAllText(Path.Combine(set.Folder, vector.File));
            if (!LicenseKeyText.TryDecode(text, out var key, out _))
            {
                continue;
            }

            var policy = VectorPolicy.Build(set.Folder, vector);
            var roots = string.Join(",", vector.Roots.Select(r => Convert.ToHexString(File.ReadAllBytes(Path.Combine(set.Folder, r)))));
            seeds.Add(new FuzzSeed($"{set.Name}/{vector.Name}", key, new LicenseKeyValidator(policy), roots, vector.Expected.Status == "Authentic"));
        }
    }
}

static void CreateFreshSeeds(List<FuzzSeed> seeds, List<TestPki> pkis)
{
    var rich = TestKeys.Sample() with
    {
        Features = 0xFEDCBA9876543210UL,
        ExpirationDate = new DateOnly(2030, 6, 30),
        CooldownDays = 30,
        UpdateEligibilityEndDate = new DateOnly(2029, 1, 1),
        EligibleReleaseDateLimit = new DateOnly(2029, 6, 1),
        MinimumMajorVersion = 2,
        MajorVersionLimit = 5,
        LicenseeName = "Zażółć 😀 GmbH",
        OrderInformation = "Order #12345 / \U0001F4E6",
        CustomData = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 },
        Extensions = [new LicenseExtension(9, 7UL), new LicenseExtension(20, new byte[] { 0xAA, 0xBB })],
    };
    var plain = TestKeys.Sample();

    // Embedded signers, with 0, 1 and 2 intermediates, and a P-384 signer.
    foreach (var (name, options, data) in new (string, TestPkiOptions, LicenseData)[]
    {
        ("fresh/embedded-p256", new TestPkiOptions(), plain),
        ("fresh/embedded-p256-rich", new TestPkiOptions(), rich),
        ("fresh/embedded-1-intermediate", new TestPkiOptions(Intermediates: 1), rich),
        ("fresh/embedded-2-intermediates", new TestPkiOptions(Intermediates: 2), plain),
        ("fresh/embedded-p384", new TestPkiOptions(SignerKey: "P-384"), rich),
    })
    {
        var pki = TestPki.Create(options);
        pkis.Add(pki);
        seeds.Add(new FuzzSeed(name, TestKeys.Sign(pki, data), new LicenseKeyValidator(TestKeys.Policy(pki)), Convert.ToHexString(pki.Root.RawData), true));
    }

    // Referenced signers, with and without an intermediate.
    foreach (var (name, intermediates) in new[] { ("fresh/referenced", 0), ("fresh/referenced-1-intermediate", 1) })
    {
        var pki = TestPki.Create(new TestPkiOptions(Intermediates: intermediates));
        pkis.Add(pki);
        var policy = TestKeys.Policy(pki, b => b.AddReferencedSigner(pki.Signer, [.. pki.Intermediates]));
        seeds.Add(new FuzzSeed(name, TestKeys.Sign(pki, rich, SignerMode.Referenced), new LicenseKeyValidator(policy), Convert.ToHexString(pki.Root.RawData), true));
    }
}
