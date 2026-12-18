// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AlliedBits.LicenseKeyLib.Tests.Vectors;

/// <summary>The shape of <c>testvectors/v1/vectors.json</c>.</summary>
internal sealed class VectorFile
{
    public int FormatVersion { get; set; } = 1;

    public List<Base32Vector> Base32 { get; set; } = [];

    public List<Base32TextVector> Base32Text { get; set; } = [];

    public List<BodyVector> Bodies { get; set; } = [];

    public List<KeyVector> Keys { get; set; } = [];
}

internal sealed class Base32Vector
{
    public string Hex { get; set; } = string.Empty;

    public string Text { get; set; } = string.Empty;
}

/// <summary>Text that a decoder must accept (Hex set) or refuse (Error set).</summary>
internal sealed class Base32TextVector
{
    public string Name { get; set; } = string.Empty;

    public string Text { get; set; } = string.Empty;

    public string? Hex { get; set; }

    public string? Error { get; set; }
}

internal sealed class BodyVector
{
    public string Name { get; set; } = string.Empty;

    public DataVector Data { get; set; } = new();

    public string BodyHex { get; set; } = string.Empty;
}

internal sealed class KeyVector
{
    public string Name { get; set; } = string.Empty;

    public string File { get; set; } = string.Empty;

    public List<string> Roots { get; set; } = [];

    public string SignerEku { get; set; } = string.Empty;

    public List<int> AllowedSuites { get; set; } = [];

    public List<ReferencedSignerVector> ReferencedSigners { get; set; } = [];

    public List<DistrustedVector> Distrusted { get; set; } = [];

    public List<ulong> Revoked { get; set; } = [];

    public ExpectedResult Expected { get; set; } = new();

    public List<EvaluationVector> Evaluations { get; set; } = [];
}

internal sealed class ReferencedSignerVector
{
    public string Signer { get; set; } = string.Empty;

    public List<string> Cas { get; set; } = [];
}

internal sealed class DistrustedVector
{
    public string SpkiSha256 { get; set; } = string.Empty;

    public string? Cutoff { get; set; }

    public List<ulong> AllowedLicenseIds { get; set; } = [];
}

internal sealed class ExpectedResult
{
    public string Status { get; set; } = string.Empty;

    public string Detail { get; set; } = string.Empty;

    public ulong? LicenseId { get; set; }

    public DataVector? Data { get; set; }
}

internal sealed class EvaluationVector
{
    public ContextVector Context { get; set; } = new();

    public ExpectedEvaluation Expected { get; set; } = new();
}

internal sealed class ContextVector
{
    public int ProductId { get; set; }

    public int MajorVersion { get; set; }

    public string ReleaseDate { get; set; } = string.Empty;

    /// <summary>The local date the evaluation clock shows (12:00 UTC, local zone UTC).</summary>
    public string Today { get; set; } = string.Empty;
}

internal sealed class ExpectedEvaluation
{
    public string Term { get; set; } = string.Empty;

    public int? DaysLeft { get; set; }

    public bool IsVersionCovered { get; set; }

    public string VersionFailures { get; set; } = string.Empty;

    public bool IsUpdateEligible { get; set; }

    public bool CanRun { get; set; }

    public bool ClockBehind { get; set; }
}

internal sealed class ExtensionVector
{
    public int FieldNumber { get; set; }

    public ulong? Value { get; set; }

    public string? BytesHex { get; set; }
}

/// <summary>Every <see cref="LicenseData"/> field in its file form: dates as yyyy-MM-dd, bytes as lower-case hex, absent optional fields omitted.</summary>
internal sealed class DataVector
{
    public bool IsEvaluation { get; set; }

    public int ProductId { get; set; }

    public int LicenseTypeId { get; set; }

    public ulong LicenseId { get; set; }

    public string IssueDate { get; set; } = string.Empty;

    public int Seats { get; set; }

    public ulong Features { get; set; }

    public string LicenseeName { get; set; } = string.Empty;

    public string? ExpirationDate { get; set; }

    public int? CooldownDays { get; set; }

    public string? UpdateEligibilityEndDate { get; set; }

    public string? EligibleReleaseDateLimit { get; set; }

    public int? MinimumMajorVersion { get; set; }

    public int? MajorVersionLimit { get; set; }

    public string? OrderInformation { get; set; }

    public string? CustomDataHex { get; set; }

    public List<ExtensionVector>? Extensions { get; set; }

    public static DataVector From(LicenseData data) => new()
    {
        IsEvaluation = data.IsEvaluation,
        ProductId = data.ProductId,
        LicenseTypeId = data.LicenseTypeId,
        LicenseId = data.LicenseId,
        IssueDate = VectorDates.Format(data.IssueDate),
        Seats = data.Seats,
        Features = data.Features,
        LicenseeName = data.LicenseeName,
        ExpirationDate = VectorDates.Format(data.ExpirationDate),
        CooldownDays = data.CooldownDays,
        UpdateEligibilityEndDate = VectorDates.Format(data.UpdateEligibilityEndDate),
        EligibleReleaseDateLimit = VectorDates.Format(data.EligibleReleaseDateLimit),
        MinimumMajorVersion = data.MinimumMajorVersion,
        MajorVersionLimit = data.MajorVersionLimit,
        OrderInformation = data.OrderInformation,
        CustomDataHex = data.CustomData is { } custom ? Convert.ToHexStringLower(custom.Span) : null,
        Extensions = data.Extensions.Count == 0
            ? null
            : [.. data.Extensions.Select(e => new ExtensionVector
            {
                FieldNumber = e.FieldNumber,
                Value = e.IsBytes ? null : e.Value,
                BytesHex = e.IsBytes ? Convert.ToHexStringLower(e.Bytes.Span) : null,
            })],
    };

    public LicenseData ToLicenseData() => new()
    {
        IsEvaluation = IsEvaluation,
        ProductId = ProductId,
        LicenseTypeId = LicenseTypeId,
        LicenseId = LicenseId,
        IssueDate = VectorDates.Parse(IssueDate),
        Seats = Seats,
        Features = Features,
        LicenseeName = LicenseeName,
        ExpirationDate = VectorDates.ParseOrNull(ExpirationDate),
        CooldownDays = CooldownDays,
        UpdateEligibilityEndDate = VectorDates.ParseOrNull(UpdateEligibilityEndDate),
        EligibleReleaseDateLimit = VectorDates.ParseOrNull(EligibleReleaseDateLimit),
        MinimumMajorVersion = MinimumMajorVersion,
        MajorVersionLimit = MajorVersionLimit,
        OrderInformation = OrderInformation,
        CustomData = CustomDataHex is null ? default(ReadOnlyMemory<byte>?) : Convert.FromHexString(CustomDataHex),
        Extensions = Extensions is null
            ? []
            : [.. Extensions.Select(e => e.BytesHex is null
                ? new LicenseExtension(e.FieldNumber, e.Value ?? 0UL)
                : new LicenseExtension(e.FieldNumber, Convert.FromHexString(e.BytesHex)))],
    };
}

internal static class VectorDates
{
    public static string Format(DateOnly date) => date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    public static string? Format(DateOnly? date) => date is { } d ? Format(d) : null;

    public static DateOnly Parse(string text) => DateOnly.ParseExact(text, "yyyy-MM-dd", CultureInfo.InvariantCulture);

    public static DateOnly? ParseOrNull(string? text) => text is null ? null : Parse(text);
}

/// <summary>JSON settings of the vector file: camelCase, indented, absent values omitted, LF line ends.</summary>
internal static class VectorJson
{
    public static JsonSerializerOptions Options { get; } = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        NewLine = "\n",
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
}

/// <summary>A loaded vector folder.</summary>
internal sealed record VectorSet(string Name, string Folder, VectorFile File);

/// <summary>Finds the repository's <c>testvectors/v*</c> folders from the test binaries.</summary>
internal static class VectorFolder
{
    public static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "AlliedBits.LicenseKeyLib.slnx")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        throw new InvalidOperationException("repository-root-not-found");
    }

    public static string TestVectors() => Path.Combine(RepositoryRoot(), "testvectors");

    public static string V1() => Path.Combine(TestVectors(), "v1");

    /// <summary>Loads every <c>testvectors/v*</c> folder that has a <c>vectors.json</c>; a later set is picked up without a code change.</summary>
    public static IReadOnlyList<VectorSet> LoadAll()
    {
        var sets = new List<VectorSet>();
        foreach (var folder in Directory.EnumerateDirectories(TestVectors(), "v*").Order(StringComparer.Ordinal))
        {
            var path = Path.Combine(folder, "vectors.json");
            if (!File.Exists(path))
            {
                continue;
            }

            var file = JsonSerializer.Deserialize<VectorFile>(File.ReadAllText(path), VectorJson.Options)
                ?? throw new InvalidOperationException("vectors-empty");
            sets.Add(new VectorSet(Path.GetFileName(folder), folder, file));
        }

        return sets;
    }
}

/// <summary>Builds the trust policy a key vector describes, from the files only.</summary>
internal static class VectorPolicy
{
    public static LicenseTrustPolicy Build(string folder, KeyVector vector)
    {
        var builder = new LicenseTrustPolicyBuilder().RequireSignerEku(vector.SignerEku);
        foreach (var root in vector.Roots)
        {
            builder.AddRoot(File.ReadAllBytes(Path.Combine(folder, root)));
        }

        builder.AllowSuites([.. vector.AllowedSuites.Select(s => (SignatureSuite)s)]);
        foreach (var referenced in vector.ReferencedSigners)
        {
            using var signer = Load(folder, referenced.Signer);
            var cas = referenced.Cas.Select(c => Load(folder, c)).ToArray();
            try
            {
                builder.AddReferencedSigner(signer, cas);
            }
            finally
            {
                foreach (var ca in cas)
                {
                    ca.Dispose();
                }
            }
        }

        foreach (var distrusted in vector.Distrusted)
        {
            builder.Distrust(Convert.FromHexString(distrusted.SpkiSha256), VectorDates.ParseOrNull(distrusted.Cutoff), distrusted.AllowedLicenseIds);
        }

        builder.Revoke([.. vector.Revoked]);
        return builder.Build();
    }

    private static System.Security.Cryptography.X509Certificates.X509Certificate2 Load(string folder, string file) =>
        System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(File.ReadAllBytes(Path.Combine(folder, file)));
}
