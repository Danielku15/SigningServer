using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NUnit.Framework;

namespace SigningServer.Authenticode.Tests;

/// <summary>
/// Throw-away certificates, created once for all tests.
/// </summary>
internal static class TestCertificates
{
    private const string CodeSigning = "1.3.6.1.5.5.7.3.3";
    private const string TimeStamping = "1.3.6.1.5.5.7.3.8";

    private static readonly DateTimeOffset Yesterday = DateTimeOffset.UtcNow.AddDays(-1);

    public static X509Certificate2 Root { get; } = CreateRoot();
    public static X509Certificate2 Rsa { get; } = IssueRsa("CN=Test RSA", CodeSigning, 30);
    public static X509Certificate2 Expired { get; } = IssueRsa("CN=Test Expired", CodeSigning, 0.5);
    public static X509Certificate2 EcP256 { get; } = IssueEc("CN=Test P-256", ECCurve.NamedCurves.nistP256);
    public static X509Certificate2 EcP384 { get; } = IssueEc("CN=Test P-384", ECCurve.NamedCurves.nistP384);
    public static X509Certificate2 Timestamping { get; } = IssueRsa("CN=Test TSA", TimeStamping, 30);
    public static X509Certificate2 ExpiredTimestamping { get; } = IssueRsa("CN=Test Expired TSA", TimeStamping, 0.5);

    public static AsymmetricAlgorithm GetPrivateKey(X509Certificate2 certificate) =>
        certificate.GetRSAPrivateKey() ?? (AsymmetricAlgorithm)certificate.GetECDsaPrivateKey()!;

    /// <summary>
    /// Ignores the current test if the crypto policy of the system forbids signatures with the algorithm.
    /// </summary>
    public static void RequireSignaturesWith(HashAlgorithmName algorithm)
    {
        try
        {
            Rsa.GetRSAPrivateKey()!.SignData([], algorithm, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            Assert.Ignore($"{algorithm} signatures are disabled by the crypto policy of this system");
        }
    }

    private static X509Certificate2 CreateRoot()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Test Root", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        return request.CreateSelfSigned(Yesterday, Yesterday.AddDays(40));
    }

    private static X509Certificate2 IssueRsa(string subject, string usage, double days)
    {
        var key = RSA.Create(2048);
        return Issue(new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), usage, days)
            .CopyWithPrivateKey(key);
    }

    private static X509Certificate2 IssueEc(string subject, ECCurve curve)
    {
        var key = ECDsa.Create(curve);
        return Issue(new CertificateRequest(subject, key, HashAlgorithmName.SHA256), CodeSigning, 30).CopyWithPrivateKey(key);
    }

    private static X509Certificate2 Issue(CertificateRequest request, string usage, double days)
    {
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], true));
        var generator = X509SignatureGenerator.CreateForRSA(Root.GetRSAPrivateKey()!, RSASignaturePadding.Pkcs1);
        return request.Create(Root.SubjectName, generator, Yesterday, Yesterday.AddDays(days), Guid.NewGuid().ToByteArray());
    }
}
