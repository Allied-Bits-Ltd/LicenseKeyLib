// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using AlliedBits.LicenseKeyLib.Generation;
using AlliedBits.LicenseKeyLib.Tests.Support;
using Microsoft.Extensions.Time.Testing;

namespace AlliedBits.LicenseKeyLib.Tests.Vectors;

/// <summary>
/// Writes <c>testvectors/v1</c> once. The vectors are immutable after they are committed: a new vector set is a new folder.
/// Run: <c>LICENSEKEYLIB_WRITE_VECTORS=1 dotnet test --project tests/AlliedBits.LicenseKeyLib.Tests --filter-class "AlliedBits.LicenseKeyLib.Tests.Vectors.TestVectorWriter" --explicit only</c>.
/// Only public material is written (certificates and keys); the test PKIs and their private keys are dropped after each case.
/// </summary>
public class TestVectorWriter
{
    private static readonly DateOnly Issue = new(2026, 12, 15);
    private static readonly int[] DefaultSuites = [1, 2, 3, 4, 5];

    [Fact(Explicit = true)]
    public void Write_vectors()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("LICENSEKEYLIB_WRITE_VECTORS") == "1", "Set LICENSEKEYLIB_WRITE_VECTORS=1 to write the vectors.");

        var folder = VectorFolder.V1();
        var jsonPath = Path.Combine(folder, "vectors.json");
        Assert.False(File.Exists(jsonPath), "The vectors are immutable once committed; create a new folder for a new set.");
        Directory.CreateDirectory(folder);

        var file = new VectorFile();
        WriteBase32(file);
        WriteBodies(file);
        new Cases(folder, file).Run();

        File.WriteAllText(jsonPath, JsonSerializer.Serialize(file, VectorJson.Options) + "\n", new System.Text.UTF8Encoding(false));
    }

    private static void WriteBase32(VectorFile file)
    {
        // Reference values fixed by hand (design section 8), then random data of several lengths.
        var references = new (string Hex, string Text)[] { (string.Empty, "0"), ("00", "000"), ("ff", "ZWN") };
        foreach (var (hex, text) in references)
        {
            Assert.Equal(text, LicenseKeyText.Encode(Convert.FromHexString(hex)));
            file.Base32.Add(new Base32Vector { Hex = hex, Text = text });
        }

        AddBase32(file, Convert.FromHexString("52E6EF6401"));
        Assert.StartsWith("ABKEYS01", file.Base32[^1].Text, StringComparison.Ordinal);
        foreach (var length in new[] { 1, 7, 40 })
        {
            AddBase32(file, RandomNumberGenerator.GetBytes(length));
        }

        // Text that must decode to the header bytes (lowercase, aliases, separators) and text that must be refused.
        const string header = "52e6ef6401";
        foreach (var (name, text) in new[]
        {
            ("lowercase", "abkeys01v"),
            ("alias-o-for-0", "ABKEYSO1V"),
            ("alias-i-for-1", "ABKEYS0IV"),
            ("alias-l-for-1", "ABKEYS0LV"),
            ("hyphens", "ABKEY-S01V"),
            ("spaces-and-line-breaks", " ABKEY\r\nS01V\n"),
        })
        {
            Assert.True(LicenseKeyText.TryDecode(text, out var bytes, out var error), error);
            Assert.Equal(header, Convert.ToHexStringLower(bytes!));
            file.Base32Text.Add(new Base32TextVector { Name = name, Text = text, Hex = header });
        }

        foreach (var (name, text, expectedError) in new[]
        {
            ("wrong-check-symbol", "ABKEYS01W", "check-symbol-mismatch"),
            ("non-zero-padding", "011", "non-zero-padding"), // one byte, the pad bits of the last data symbol are 01; the check symbol is valid
        })
        {
            Assert.False(LicenseKeyText.TryDecode(text, out _, out var error));
            Assert.Equal(expectedError, error);
            file.Base32Text.Add(new Base32TextVector { Name = name, Text = text, Error = error });
        }
    }

    private static void AddBase32(VectorFile file, byte[] bytes)
    {
        var text = LicenseKeyText.Encode(bytes);
        Assert.True(LicenseKeyText.TryDecode(text, out var back, out _));
        Assert.Equal(bytes, back);
        file.Base32.Add(new Base32Vector { Hex = Convert.ToHexStringLower(bytes), Text = text });
    }

    private static void WriteBodies(VectorFile file)
    {
        var minimal = new LicenseData
        {
            ProductId = 1,
            LicenseTypeId = 1,
            LicenseId = 42,
            IssueDate = new DateOnly(2027, 1, 10),
            Seats = 5,
            LicenseeName = "ACME Ltd.",
        };
        AddBody(file, "minimal", minimal, "00 01 01 2A 8F 4D 0A 00 09 41 43 4D 45 20 4C 74 64 2E");
        AddBody(file, "seats-unlimited", minimal with { Seats = -1 }, "00 01 01 2A 8F 4D 01 00 09 41 43 4D 45 20 4C 74 64 2E");
        AddBody(file, "evaluation-flag", minimal with { IsEvaluation = true }, "01 01 01 2A 8F 4D 0A 00 09 41 43 4D 45 20 4C 74 64 2E");
        AddBody(file, "all-fields", Cases.ProfileData(), null);
    }

    private static void AddBody(VectorFile file, string name, LicenseData data, string? intendedHex)
    {
        var writer = new ArrayBufferWriter<byte>();
        BodyCodec.Write(data, writer);
        var hex = Convert.ToHexStringLower(writer.WrittenSpan);
        if (intendedHex is not null)
        {
            Assert.Equal(intendedHex.Replace(" ", string.Empty, StringComparison.Ordinal).ToLowerInvariant(), hex);
        }

        file.Bodies.Add(new BodyVector { Name = name, Data = DataVector.From(data), BodyHex = hex });
    }

    private sealed record Eval(int Major, string Release, string Today);

    private sealed class Cases(string folder, VectorFile file)
    {
        public static LicenseData ProfileData() => new()
        {
            IsEvaluation = false,
            ProductId = 1,
            LicenseTypeId = 2,
            LicenseId = 1234567890123UL,
            IssueDate = Issue,
            Seats = 25,
            Features = 0xFFFF_FFFF_FFFF_FFFFUL,
            LicenseeName = "M\u00FCller & S\u00F6hne GmbH",
            ExpirationDate = new DateOnly(2027, 12, 15),
            CooldownDays = 30,
            UpdateEligibilityEndDate = new DateOnly(2027, 12, 15),
            EligibleReleaseDateLimit = new DateOnly(2027, 9, 1),
            MinimumMajorVersion = 2,
            MajorVersionLimit = 3,
            OrderInformation = "ORD-2026-00017 / Reseller Z\u00FCrich",
            CustomData = Convert.FromHexString("0102030405060708"),
        };

        public void Run()
        {
            // Valid keys.
            using (var pki = TestPki.Create())
            {
                Valid("allied-bits-profile", pki, ProfileData(), evals:
                [
                    new Eval(2, "2027-03-01", "2027-06-01"), // active, covered, update-eligible
                    new Eval(3, "2027-03-01", "2027-06-01"), // major version limit reached
                    new Eval(1, "2027-03-01", "2027-06-01"), // below the minimum major version
                    new Eval(2, "2027-10-01", "2027-11-01"), // released after the eligible release date limit (before the update end date): the limit wins
                    new Eval(2, "2027-03-01", "2027-12-20"), // grace period; update eligibility over
                    new Eval(2, "2027-03-01", "2028-02-01"), // expired
                    new Eval(2, "2027-03-01", "2026-12-10"), // the clock is behind the issue date
                ]);
            }

            using (var pki = TestPki.Create())
            {
                Valid("minimal", pki, Basic(2), evals: [new Eval(1, "2027-03-01", "2027-06-01")]); // perpetual
            }

            using (var pki = TestPki.Create())
            {
                Valid("referenced", pki, Basic(3), mode: SignerMode.Referenced);
            }

            using (var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1)))
            {
                Valid("referenced-one-intermediate", pki, Basic(6), mode: SignerMode.Referenced);
            }

            using (var pki = TestPki.Create(new TestPkiOptions(Intermediates: 1)))
            {
                Valid("one-intermediate", pki, Basic(4));
            }

            using (var pki = TestPki.Create(new TestPkiOptions(Intermediates: 2)))
            {
                Valid("two-intermediates", pki, Basic(5));
            }

            Suite("suite-1-ecdsa-p256", "P-256", SignatureSuite.EcdsaP256Sha256, 11);
            Suite("suite-2-ecdsa-p384", "P-384", SignatureSuite.EcdsaP384Sha384, 12);
            Suite("suite-3-ecdsa-p521", "P-521", SignatureSuite.EcdsaP521Sha512, 13);
            Suite("suite-4-rsa-pss-sha256", "RSA-2048", SignatureSuite.RsaPssSha256, 14);
            Suite("suite-5-rsa-pss-sha384", "RSA-2048", SignatureSuite.RsaPssSha384, 15);
            Suite("suite-6-rsa-pkcs1-sha256", "RSA-2048", SignatureSuite.RsaPkcs1Sha256, 16, allowSuite6: true);

            using (var pki = TestPki.Create(new TestPkiOptions(SignerKey: "RSA-2048")))
            {
                // The same kind of key under the default policy (suites 1-5): refused.
                var key = Generate(pki, Basic(17), SignatureSuite.RsaPkcs1Sha256, SignerMode.Embedded);
                Finish("suite-6-refused-by-default-policy", pki, key, LicenseValidationStatus.UnsupportedAlgorithm, null, null);
            }

            using (var pki = TestPki.Create())
            {
                var data = Basic(20) with
                {
                    IsEvaluation = true,
                    ExpirationDate = new DateOnly(2027, 1, 14),
                    CooldownDays = 7,
                };
                Valid("evaluation-license", pki, data, evals: [new Eval(1, "2027-01-05", "2027-01-10")]);
            }

            using (var pki = TestPki.Create())
            {
                // Fields 1001 and 1002 are reserved for private and test use: the format will never assign them, so these
                // keys stay "unknown non-critical extensions" for every future version.
                var data = Basic(21) with
                {
                    Extensions = [new LicenseExtension(1001, 123456UL), new LicenseExtension(1002, new byte[] { 0xCA, 0xFE })],
                };
                Valid("unknown-noncritical-extension", pki, data);
            }

            // Distrust that does not refuse: issued before the cut-off, and allow-listed.
            using (var pki = TestPki.Create())
            {
                Valid("distrusted-after-issue-date", pki, Basic(22), mutate: v => v.Distrusted.Add(Distrust(pki, "2026-12-20", [])));
            }

            using (var pki = TestPki.Create())
            {
                Valid("distrusted-allow-listed", pki, Basic(23), mutate: v => v.Distrusted.Add(Distrust(pki, "2026-12-01", [23UL])));
            }

            // Refusals.
            using (var pki = TestPki.Create())
            {
                // Field 1000 (reserved for private and test use, never assigned), critical, varint 1: unknown to every validator, now and later.
                var key = LicenseKeyText.Encode(TestKeys.SignBody(pki, BodyOf(Basic(30), [0xA2, 0x1F, 0x01])));
                Finish("unknown-critical-field", pki, key, LicenseValidationStatus.UnsupportedCriticalField, null, null);
            }

            using (var pki = TestPki.Create())
            {
                var bytes = BinaryOf(pki, Basic(31));
                bytes[4] = 0xFF; // reserved, never assigned: refused before the signature is looked at
                Finish("unknown-version-byte", pki, LicenseKeyText.Encode(bytes), LicenseValidationStatus.UnsupportedFormatVersion, null, null);
            }

            using (var pki = TestPki.Create())
            {
                var bytes = BinaryOf(pki, Basic(32));
                bytes[^1] ^= 0xFF;
                Finish("bad-signature", pki, LicenseKeyText.Encode(bytes), LicenseValidationStatus.SignatureInvalid, null, null);
            }

            using (var pki = TestPki.Create())
            using (var other = TestPki.Create())
            {
                var key = LicenseKeyText.Encode(BinaryOf(pki, Basic(33)));
                var vector = NewVector("wrong-root", other.Root.RawData, "wrong-root.other-root.cer");
                Write(vector.File, key);
                Complete(vector, LicenseValidationStatus.ChainUntrusted, null);
            }

            using (var pki = TestPki.Create(new TestPkiOptions(SignerEku: false)))
            {
                var key = LicenseKeyText.Encode(TestKeys.Sign(pki, Basic(34)));
                Finish("missing-eku", pki, key, LicenseValidationStatus.SignerNotAuthorized, null, null);
            }

            using (var pki = TestPki.Create())
            {
                var key = Generate(pki, Basic(35), null, SignerMode.Embedded);
                Finish("revoked", pki, key, LicenseValidationStatus.Revoked, null, v => v.Revoked.Add(35UL));
            }

            using (var pki = TestPki.Create())
            {
                var key = Generate(pki, Basic(36), null, SignerMode.Embedded);
                Finish("distrusted-with-cutoff", pki, key, LicenseValidationStatus.SignerDistrusted, null, v => v.Distrusted.Add(Distrust(pki, "2026-12-01", [])));
            }

            // Re-signed bodies that reach the body parser: a byte after the last field, and the reserved licence-flag bit 63.
            using (var pki = TestPki.Create())
            {
                var key = LicenseKeyText.Encode(TestKeys.SignBody(pki, BodyOf(Basic(37), [0x00])));
                Finish("malformed-trailing-byte", pki, key, LicenseValidationStatus.Malformed, null, null);
            }

            using (var pki = TestPki.Create())
            {
                var body = BodyOf(Basic(38), []);
                Assert.Equal(0x00, body[0]); // licence flags: no bit set, one byte

                // Bit 63 is reserved and never assigned (format section 10), so this key stays refused by every version.
                byte[] bit63 = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
                var key = LicenseKeyText.Encode(TestKeys.SignBody(pki, [.. bit63, .. body.AsSpan(1)]));
                Finish("reserved-licence-flag", pki, key, LicenseValidationStatus.UnsupportedCriticalField, null, null);
            }
        }

        private static byte[] BodyOf(LicenseData data, byte[] suffix)
        {
            var writer = new ArrayBufferWriter<byte>();
            BodyCodec.Write(data, writer);
            return [.. writer.WrittenSpan, .. suffix];
        }

        private static LicenseData Basic(ulong id) => new()
        {
            ProductId = 1,
            LicenseTypeId = 1,
            LicenseId = id,
            IssueDate = Issue,
            Seats = 5,
            LicenseeName = "ACME Ltd.",
        };

        private static DistrustedVector Distrust(TestPki pki, string cutoff, List<ulong> allowed) => new()
        {
            SpkiSha256 = Convert.ToHexStringLower(LicenseTrustPolicy.ComputeSpkiSha256(pki.Signer)),
            Cutoff = cutoff,
            AllowedLicenseIds = allowed,
        };

        private static string Generate(TestPki pki, LicenseData data, SignatureSuite? suite, SignerMode mode)
        {
            using var signer = CertificateLicenseSigner.FromCertificate(pki.Signer, pki.Intermediates, false, suite);
            var generator = new LicenseKeyGenerator(signer, new LicenseKeyGeneratorOptions
            {
                SignerEku = TestPki.Eku,
                SignerMode = mode,
                TimeProvider = new FakeTimeProvider(new DateTimeOffset(2026, 12, 15, 12, 0, 0, TimeSpan.Zero)),
            });
            return generator.Generate(data);
        }

        private static byte[] BinaryOf(TestPki pki, LicenseData data)
        {
            Assert.True(LicenseKeyText.TryDecode(Generate(pki, data, null, SignerMode.Embedded), out var bytes, out _));
            return bytes!;
        }

        private void Suite(string name, string signerKey, SignatureSuite suite, ulong id, bool allowSuite6 = false)
        {
            using var pki = TestPki.Create(new TestPkiOptions(SignerKey: signerKey));
            var key = Generate(pki, Basic(id), suite, SignerMode.Embedded);
            Finish(name, pki, key, LicenseValidationStatus.Authentic, Basic(id), v =>
            {
                if (allowSuite6)
                {
                    v.AllowedSuites.Add(6);
                }
            });
        }

        private void Valid(string name, TestPki pki, LicenseData data, SignerMode mode = SignerMode.Embedded, Eval[]? evals = null, Action<KeyVector>? mutate = null)
        {
            var key = Generate(pki, data, null, mode);
            Finish(name, pki, key, LicenseValidationStatus.Authentic, data, mutate, evals);
        }

        private KeyVector NewVector(string name, byte[] rootDer, string rootFile)
        {
            Write(rootFile, rootDer);
            return new KeyVector
            {
                Name = name,
                File = name + ".txt",
                Roots = [rootFile],
                SignerEku = TestPki.Eku,
                AllowedSuites = [.. DefaultSuites],
            };
        }

        private void Write(string name, byte[] bytes) => File.WriteAllBytes(Path.Combine(folder, name), bytes);

        private void Write(string name, string text) => File.WriteAllBytes(Path.Combine(folder, name), new System.Text.UTF8Encoding(false).GetBytes(text));

        private void Finish(string name, TestPki pki, string key, LicenseValidationStatus intended, LicenseData? data, Action<KeyVector>? mutate, Eval[]? evals = null)
        {
            var vector = NewVector(name, pki.Root.RawData, name + ".root.cer");
            Write(vector.File, key);
            if (IsReferenced(key))
            {
                // Referenced mode: the policy carries the signer and its CA certificates.
                var referenced = new ReferencedSignerVector { Signer = name + ".signer.cer" };
                Write(referenced.Signer, pki.Signer.RawData);
                for (var i = 0; i < pki.Intermediates.Count; i++)
                {
                    var ca = name + ".ca" + (i + 1) + ".cer";
                    Write(ca, pki.Intermediates[i].RawData);
                    referenced.Cas.Add(ca);
                }

                vector.ReferencedSigners.Add(referenced);
            }

            mutate?.Invoke(vector);
            Complete(vector, intended, data, evals);
        }

        private void Complete(KeyVector vector, LicenseValidationStatus intended, LicenseData? data, Eval[]? evals = null)
        {
            var policy = VectorPolicy.Build(folder, vector);
            var result = new LicenseKeyValidator(policy).Validate(File.ReadAllText(Path.Combine(folder, vector.File)));
            Assert.Equal(intended, result.Status);
            vector.Expected = new ExpectedResult { Status = result.Status.ToString(), Detail = result.Detail, LicenseId = result.LicenseId };
            if (intended == LicenseValidationStatus.Authentic)
            {
                Assert.True(result.IsAuthentic);
                var normalized = result.License.Data;
                Assert.Equal(data, normalized);
                vector.Expected.Data = DataVector.From(normalized);
                foreach (var eval in evals ?? [])
                {
                    AddEvaluation(vector, result.License, eval);
                }
            }

            if (vector.Name == "suite-6-refused-by-default-policy")
            {
                Assert.Equal("suite-not-allowed-6", result.Detail);
            }

            file.Keys.Add(vector);
        }

        private static void AddEvaluation(KeyVector vector, AuthenticLicense license, Eval eval)
        {
            var release = VectorDates.Parse(eval.Release);
            var today = VectorDates.Parse(eval.Today);
            var clock = new FakeTimeProvider(new DateTimeOffset(today.Year, today.Month, today.Day, 12, 0, 0, TimeSpan.Zero));
            clock.SetLocalTimeZone(TimeZoneInfo.Utc);
            var evaluation = LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext
            {
                ProductId = license.Data.ProductId,
                MajorVersion = eval.Major,
                ReleaseDate = release,
                TimeProvider = clock,
            });
            vector.Evaluations.Add(new EvaluationVector
            {
                Context = new ContextVector { ProductId = license.Data.ProductId, MajorVersion = eval.Major, ReleaseDate = eval.Release, Today = eval.Today },
                Expected = new ExpectedEvaluation
                {
                    Term = evaluation.Term.ToString(),
                    DaysLeft = evaluation.DaysLeft,
                    IsVersionCovered = evaluation.IsVersionCovered,
                    VersionFailures = evaluation.VersionFailures.ToString(),
                    IsUpdateEligible = evaluation.IsUpdateEligible,
                    CanRun = evaluation.CanRun,
                    ClockBehind = evaluation.ClockBehind,
                },
            });
        }

        // Text starts with ABKEYS0 then the version symbol; the flags byte follows, so decode to look at it.
        private static bool IsReferenced(string key)
        {
            Assert.True(LicenseKeyText.TryDecode(key, out var bytes, out _));
            return bytes is { Length: > 5 } && (bytes[5] & 0x03) == 1;
        }
    }
}
