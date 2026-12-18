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
/// Run: <c>LICENSEKEYLIB_WRITE_VECTORS=1 dotnet test --project tests/AlliedBits.LicenseKeyLib.Tests --filter-class "AlliedBits.LicenseKeyLib.Tests.Vectors.TestVectorWriter"</c>.
/// Only public material is written (certificates and keys); the test PKIs and their private keys are dropped after each case.
/// </summary>
public class TestVectorWriter
{
    private static readonly DateOnly Issue = new(2026, 12, 15);
    private static readonly DateTimeOffset EvaluationClock = new(2027, 6, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly int[] DefaultSuites = [1, 2, 3, 4, 5];

    [Fact(Explicit = true)]
    public void Write_vectors()
    {
        if (Environment.GetEnvironmentVariable("LICENSEKEYLIB_WRITE_VECTORS") != "1")
        {
            return;
        }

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
        AddBody(file, "minimal", minimal, "00 01 01 2A 8F 4D 0A 00 09 41 43 4D 45 20 4C 74 64 2E".Replace(" ", string.Empty, StringComparison.Ordinal));
        AddBody(file, "all-fields", Cases.ProfileData(), null);
    }

    private static void AddBody(VectorFile file, string name, LicenseData data, string? intendedHex)
    {
        var writer = new ArrayBufferWriter<byte>();
        BodyCodec.Write(data, writer);
        var hex = Convert.ToHexStringLower(writer.WrittenSpan);
        if (intendedHex is not null)
        {
            Assert.Equal(intendedHex.ToLowerInvariant(), hex);
        }

        file.Bodies.Add(new BodyVector { Name = name, Data = DataVector.From(data), BodyHex = hex });
    }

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
                Valid("allied-bits-profile", pki, ProfileData(), evaluate: true);
            }

            using (var pki = TestPki.Create())
            {
                Valid("minimal", pki, Basic(2));
            }

            using (var pki = TestPki.Create())
            {
                Valid("referenced", pki, Basic(3), mode: SignerMode.Referenced);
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

            using (var pki = TestPki.Create())
            {
                var data = Basic(20) with
                {
                    IsEvaluation = true,
                    ExpirationDate = new DateOnly(2027, 1, 14),
                    CooldownDays = 7,
                };
                Valid("evaluation-license", pki, data, evaluate: true);
            }

            using (var pki = TestPki.Create())
            {
                var data = Basic(21) with
                {
                    Extensions = [new LicenseExtension(20, 123456UL), new LicenseExtension(21, new byte[] { 0xCA, 0xFE })],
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
                var data = Basic(30);
                using var body = new MemoryStream();
                var writer = new ArrayBufferWriter<byte>();
                BodyCodec.Write(data, writer);
                body.Write(writer.WrittenSpan);
                body.Write([0x26, 0x01]); // field 9, critical, varint 1: unknown to every v1 validator
                var key = LicenseKeyText.Encode(TestKeys.SignBody(pki, body.ToArray()));
                Finish("unknown-critical-field", pki, key, LicenseValidationStatus.UnsupportedCriticalField, null, null);
            }

            using (var pki = TestPki.Create())
            {
                var bytes = BinaryOf(pki, Basic(31));
                bytes[4] = 0x02; // refused before the signature is looked at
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
                var vector = NewVector("wrong-root", other.Root.RawData, key, "wrong-root.other-root.cer");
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

        private void Valid(string name, TestPki pki, LicenseData data, SignerMode mode = SignerMode.Embedded, bool evaluate = false, Action<KeyVector>? mutate = null)
        {
            var key = Generate(pki, data, null, mode);
            Finish(name, pki, key, LicenseValidationStatus.Authentic, data, mutate, evaluate);
        }

        private KeyVector NewVector(string name, byte[] rootDer, string key, string rootFile)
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

        private void Finish(string name, TestPki pki, string key, LicenseValidationStatus intended, LicenseData? data, Action<KeyVector>? mutate, bool evaluate = false)
        {
            var vector = NewVector(name, pki.Root.RawData, key, name + ".root.cer");
            Write(vector.File, key);
            if (key.Length > 0 && IsReferenced(key))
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
            Complete(vector, intended, data, evaluate);
        }

        private void Complete(KeyVector vector, LicenseValidationStatus intended, LicenseData? data, bool evaluate = false)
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
                if (evaluate)
                {
                    AddEvaluations(vector, result.License);
                }
            }

            file.Keys.Add(vector);
        }

        private static void AddEvaluations(KeyVector vector, AuthenticLicense license)
        {
            var releases = new[] { (Major: 2, Release: new DateOnly(2027, 3, 1)), (Major: 3, Release: new DateOnly(2027, 3, 1)) };
            foreach (var (major, release) in releases)
            {
                var clock = new FakeTimeProvider(EvaluationClock);
                clock.SetLocalTimeZone(TimeZoneInfo.Utc);
                var evaluation = LicenseEvaluator.Evaluate(license, new LicenseEvaluationContext
                {
                    ProductId = license.Data.ProductId,
                    MajorVersion = major,
                    ReleaseDate = release,
                    TimeProvider = clock,
                });
                vector.Evaluations.Add(new EvaluationVector
                {
                    Context = new ContextVector { ProductId = license.Data.ProductId, MajorVersion = major, ReleaseDate = VectorDates.Format(release) },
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
        }

        // Text starts with ABKEYS0 then the version symbol; the flags byte follows, so decode to look at it.
        private static bool IsReferenced(string key)
        {
            Assert.True(LicenseKeyText.TryDecode(key, out var bytes, out _));
            return bytes is { Length: > 5 } && (bytes[5] & 0x03) == 1;
        }
    }
}
