using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NUnit.Framework;
using SigningServer.Authenticode.Signatures;
using SigningServer.Authenticode.Timestamps;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// The fixed certificates of the compatibility tests. All certificates for signing have the same subject, which is the publisher of the test packages.
/// </summary>
/// <remarks>
/// The signatures of all keys are deterministic, so that they can be compared with recorded ones.
/// </remarks>
internal sealed class CompatibilityCertificate
{
    public static readonly CompatibilityCertificate Rsa = new("Rsa");
    public static readonly CompatibilityCertificate Rsa4096 = new("Rsa4096");
    public static readonly CompatibilityCertificate SelfSigned = new("SelfSigned", hasIssuer: false);
    public static readonly CompatibilityCertificate EcP256 = new("EcP256", ecdsa: true);
    public static readonly CompatibilityCertificate EcP384 = new("EcP384", ecdsa: true);
    public static readonly CompatibilityCertificate EcP521 = new("EcP521", ecdsa: true);

    /// <summary>A certificate with another subject.</summary>
    public static readonly CompatibilityCertificate OtherPublisher = new("Timestamping", hasIssuer: false);

    /// <summary>The issuers of the certificates, which Windows has to find in its certificate stores.</summary>
    public static readonly X509Certificate2[] Issuers = [LoadCertificate("Issuer"), LoadCertificate("Root")];

    private CompatibilityCertificate(string name, bool hasIssuer = true, bool ecdsa = false)
    {
        Name = name;
        HasIssuer = hasIssuer;
        Certificate = LoadCertificate(name);
        var pem = File.ReadAllText(GetPath(name));
        AsymmetricAlgorithm key = ecdsa ? new DeterministicECDsa(pem) : RSA.Create();
        if (key is RSA rsa)
        {
            rsa.ImportFromPem(pem);
        }

        PrivateKey = key;
    }

    public static CompatibilityCertificate[] All { get; } = [Rsa, Rsa4096, SelfSigned, EcP256, EcP384, EcP521];

    public string Name { get; }
    public X509Certificate2 Certificate { get; }
    public AsymmetricAlgorithm PrivateKey { get; }
    private bool HasIssuer { get; }

    /// <summary>
    /// Gets the certificate of the local timestamp server.
    /// </summary>
    public static X509Certificate2 LoadTimestamping() => LoadWithPrivateKey("Timestamping");

    /// <summary>
    /// Gets a copy of an RSA certificate which contains the private key.
    /// </summary>
    public static X509Certificate2 LoadWithPrivateKey(string name)
    {
        using var key = RSA.Create();
        key.ImportFromPem(File.ReadAllText(GetPath(name)));
        return LoadCertificate(name).CopyWithPrivateKey(key);
    }

    public AuthenticodeSigner CreateSigner(HashAlgorithmName hashAlgorithm, ITimestampServer? timestampServer) => new(Certificate, PrivateKey, hashAlgorithm)
    {
        AdditionalCertificates = HasIssuer ? Issuers : [], TimestampServer = timestampServer
    };

    private static X509Certificate2 LoadCertificate(string name) => X509CertificateLoader.LoadCertificate(PemToDer(File.ReadAllText(GetPath(name))));

    private static byte[] PemToDer(string pem)
    {
        var field = PemEncoding.Find(pem);
        return Convert.FromBase64String(pem[field.Base64Data]);
    }

    private static string GetPath(string name) => Path.Combine(TestContext.CurrentContext.TestDirectory, "Compatibility", "Certificates", name + ".pem");
}
