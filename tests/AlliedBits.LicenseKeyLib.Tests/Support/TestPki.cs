// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AlliedBits.LicenseKeyLib.Tests.Support;

/// <summary>Options for <see cref="TestPki.Create"/>.</summary>
internal sealed record TestPkiOptions(
    string SignerKey = "P-256",
    int Intermediates = 0,
    bool SignerEku = true,
    string? OtherEku = null,
    bool SignerIsCa = false,
    bool SignerKeyUsageDigitalSignature = true,
    DateTimeOffset? SignerNotBefore = null,
    DateTimeOffset? SignerNotAfter = null,
    bool IntermediateHasCaConstraints = true,
    string? IntermediateEku = null);

/// <summary>A throw-away certificate chain for tests: P-384 root, optional P-256 intermediates, one signer.</summary>
internal sealed class TestPki : IDisposable
{
    /// <summary>The licence EKU the signer carries.</summary>
    public const string Eku = "2.25.188026023633945711327794298033842712523";

    private readonly List<IDisposable> _disposables = [];

    private TestPki(X509Certificate2 root, List<X509Certificate2> intermediates, X509Certificate2 signer)
    {
        Root = root;
        Intermediates = intermediates;
        Signer = signer;
    }

    /// <summary>Gets the root certificate (public part only).</summary>
    public X509Certificate2 Root { get; }

    /// <summary>Gets the intermediates, ordered from the signer's issuer towards the root (public parts only).</summary>
    public IReadOnlyList<X509Certificate2> Intermediates { get; }

    /// <summary>Gets the signer certificate, with its private key (never exported).</summary>
    public X509Certificate2 Signer { get; }

    /// <summary>Builds a chain.</summary>
    public static TestPki Create(TestPkiOptions? options = null)
    {
        options ??= new TestPkiOptions();
        var now = DateTimeOffset.UtcNow;
        var disposables = new List<IDisposable>();
        try
        {
            // Root.
            var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            disposables.Add(rootKey);
            var rootRequest = new CertificateRequest("CN=Test Root", rootKey, HashAlgorithmName.SHA384);
            rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, options.Intermediates, true));
            rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
            using var rootFull = rootRequest.CreateSelfSigned(now.AddDays(-365), now.AddYears(30));
            var root = X509CertificateLoader.LoadCertificate(rootFull.RawData);
            disposables.Add(root);

            // Intermediates, built from the root down; the issuer of each is the previous one.
            var issuerCert = root;
            var issuerKey = (AsymmetricAlgorithm)rootKey;
            var built = new List<X509Certificate2>();
            for (var i = 0; i < options.Intermediates; i++)
            {
                var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                disposables.Add(key);
                var request = new CertificateRequest($"CN=Test Intermediate {i + 1}", key, HashAlgorithmName.SHA256);
                if (options.IntermediateHasCaConstraints)
                {
                    var remaining = options.Intermediates - i - 1;
                    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, remaining, true));
                }

                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
                if (options.IntermediateEku is not null)
                {
                    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(options.IntermediateEku)], false));
                }

                request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
                request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuerCert, true, false));
                using var full = request.Create(issuerCert.SubjectName, Generator(issuerKey), now.AddDays(-30), now.AddYears(5), Serial());
                var pub = X509CertificateLoader.LoadCertificate(full.RawData);
                disposables.Add(pub);
                built.Add(pub);
                issuerCert = pub;
                issuerKey = key;
            }

            // Signer.
            var signerKey = CreateSignerKey(options.SignerKey);
            disposables.Add(signerKey);
            var signerRequest = signerKey switch
            {
                ECDsa ec => new CertificateRequest("CN=Test Signer", ec, HashAlgorithmName.SHA256),
                RSA rsa => new CertificateRequest("CN=Test Signer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                _ => throw new InvalidOperationException(),
            };
            signerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(options.SignerIsCa, false, 0, true));
            var usage = options.SignerKeyUsageDigitalSignature ? X509KeyUsageFlags.DigitalSignature : X509KeyUsageFlags.KeyCertSign;
            signerRequest.CertificateExtensions.Add(new X509KeyUsageExtension(usage, true));
            var ekus = new OidCollection();
            if (options.SignerEku)
            {
                ekus.Add(new Oid(Eku));
            }

            if (options.OtherEku is not null)
            {
                ekus.Add(new Oid(options.OtherEku));
            }

            if (ekus.Count > 0)
            {
                signerRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekus, true));
            }

            signerRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(signerRequest.PublicKey, false));
            signerRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuerCert, true, false));
            using var signerPublic = signerRequest.Create(
                issuerCert.SubjectName,
                Generator(issuerKey),
                options.SignerNotBefore ?? now.AddDays(-30),
                options.SignerNotAfter ?? now.AddYears(5),
                Serial());
            var signer = signerKey switch
            {
                ECDsa ec => signerPublic.CopyWithPrivateKey(ec),
                RSA rsa => signerPublic.CopyWithPrivateKey(rsa),
                _ => throw new InvalidOperationException(),
            };
            disposables.Add(signer);

            built.Reverse();
            var pki = new TestPki(root, built, signer);
            pki._disposables.AddRange(disposables);
            return pki;
        }
        catch
        {
            foreach (var d in disposables)
            {
                d.Dispose();
            }

            throw;
        }
    }

    /// <summary>Disposes every certificate and key this instance created.</summary>
    public void Dispose()
    {
        foreach (var d in _disposables)
        {
            d.Dispose();
        }

        _disposables.Clear();
    }

    private static X509SignatureGenerator Generator(AsymmetricAlgorithm key) =>
        X509SignatureGenerator.CreateForECDsa((ECDsa)key);

    private static byte[] Serial()
    {
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        if (serial[0] == 0)
        {
            serial[0] = 1;
        }

        return serial;
    }

    private static AsymmetricAlgorithm CreateSignerKey(string name) => name switch
    {
        "P-256" => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        "P-384" => ECDsa.Create(ECCurve.NamedCurves.nistP384),
        "P-521" => ECDsa.Create(ECCurve.NamedCurves.nistP521),
        "RSA-1024" => RSA.Create(1024),
        "RSA-2048" => RSA.Create(2048),
        "RSA-3072" => RSA.Create(3072),
        _ => throw new ArgumentException("Unknown signer key: " + name, nameof(name)),
    };
}
