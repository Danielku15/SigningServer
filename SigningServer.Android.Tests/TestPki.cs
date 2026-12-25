using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NUnit.Framework;

namespace SigningServer.Android.Tests;

/// <summary>
/// A throw-away root CA, issuing CA and leaf certificates, together with a Java trust store containing only the root.
/// The CAs are made available to the certificate chain engine of the current user for the duration of the tests.
/// </summary>
internal sealed class TestPki : IDisposable
{
    public const string Password = "changeit";

    private static readonly DateTimeOffset NotBefore = DateTimeOffset.UtcNow.AddDays(-1);

    private readonly X509Certificate2 _root;
    private readonly X509Certificate2 _issuing;

    public string TrustStorePath { get; }
    public X509Certificate2 Issuing => _issuing;
    public X509Certificate2 Root => _root;
    public X509Certificate2 Rsa { get; }
    public X509Certificate2 Rsa4096 { get; }
    public X509Certificate2 EcP256 { get; }
    public X509Certificate2 EcP384 { get; }
    public X509Certificate2 Timestamping { get; }

    public TestPki(string directory)
    {
        var id = Guid.NewGuid().ToString("N")[..8];
        using var rootKey = RSA.Create(3072);
        var rootRequest = new CertificateRequest($"CN=Test Root {id}", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        _root = rootRequest.CreateSelfSigned(NotBefore, NotBefore.AddYears(10));

        var issuingKey = RSA.Create(3072);
        var issuingRequest = new CertificateRequest($"CN=Test Issuing CA {id}", issuingKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        issuingRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        issuingRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        _issuing = issuingRequest.Create(_root, NotBefore, NotBefore.AddYears(5), RandomNumberGenerator.GetBytes(8)).CopyWithPrivateKey(issuingKey);

        Rsa = IssueRsa("CN=Example Corp RSA", 2048, "1.3.6.1.5.5.7.3.3");
        Rsa4096 = IssueRsa("CN=Example Corp RSA4096", 4096, "1.3.6.1.5.5.7.3.3");
        EcP256 = IssueEc("CN=Example Corp P256", ECCurve.NamedCurves.nistP256);
        EcP384 = IssueEc("CN=Example Corp P384", ECCurve.NamedCurves.nistP384);
        Timestamping = IssueRsa("CN=Example TSA", 2048, "1.3.6.1.5.5.7.3.8");

        ChangeStore(s => s.Add(PublicOnly(_issuing)));

        var rootFile = Path.Combine(directory, "root.cer");
        File.WriteAllBytes(rootFile, _root.RawData);
        TrustStorePath = Path.Combine(directory, "trust.p12");
        var (exitCode, output) = ReferenceTools.KeyTool("-importcert", "-noprompt", "-alias", "root", "-file", rootFile,
            "-keystore", TrustStorePath, "-storetype", "PKCS12", "-storepass", Password);
        Assert.That(exitCode, Is.Zero, output);
    }

    /// <summary>
    /// Writes the certificate with its key and the full chain into a key store usable by the Java tools.
    /// </summary>
    public string ExportKeyStore(X509Certificate2 certificate, string path)
    {
        var collection = new X509Certificate2Collection { certificate, PublicOnly(_issuing), PublicOnly(_root) };
        File.WriteAllBytes(path, collection.Export(X509ContentType.Pkcs12, Password)!);
        return path;
    }

    /// <summary>
    /// Ignores the current test if the crypto policy of the system does not allow SHA-1 signatures.
    /// </summary>
    public void RequireSha1()
    {
        try
        {
            Rsa.GetRSAPrivateKey()!.SignData([], HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            Assert.Ignore("SHA-1 signatures are disabled by the crypto policy of this system");
        }
    }

    /// <summary>
    /// Issues a new certificate for the existing key.
    /// </summary>
    public X509Certificate2 Renew(X509Certificate2 certificate)
    {
        var key = certificate.GetRSAPrivateKey()!;
        var request = new CertificateRequest(certificate.SubjectName, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return Issue(request, "1.3.6.1.5.5.7.3.3").CopyWithPrivateKey(key);
    }

    private X509Certificate2 IssueRsa(string subject, int keySize, string usage)
    {
        var key = RSA.Create(keySize);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return Issue(request, usage).CopyWithPrivateKey(key);
    }

    private X509Certificate2 IssueEc(string subject, ECCurve curve)
    {
        var key = ECDsa.Create(curve);
        return Issue(new CertificateRequest(subject, key, HashAlgorithmName.SHA256), "1.3.6.1.5.5.7.3.3").CopyWithPrivateKey(key);
    }

    private X509Certificate2 Issue(CertificateRequest request, string usage)
    {
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], true));
        var generator = X509SignatureGenerator.CreateForRSA(_issuing.GetRSAPrivateKey()!, RSASignaturePadding.Pkcs1);
        return request.Create(_issuing.SubjectName, generator, NotBefore, NotBefore.AddDays(459), RandomNumberGenerator.GetBytes(8));
    }

    private static X509Certificate2 PublicOnly(X509Certificate2 certificate) =>
        X509CertificateLoader.LoadCertificate(certificate.RawData);

    private static void ChangeStore(Action<X509Store> change)
    {
        using var store = new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        change(store);
    }

    public void Dispose()
    {
        ChangeStore(s => s.Remove(PublicOnly(_issuing)));
    }
}
