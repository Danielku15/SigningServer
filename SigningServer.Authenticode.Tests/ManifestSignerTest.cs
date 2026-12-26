using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Threading.Tasks;
using System.Xml;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.Timestamps;
using SigningServer.ClickOnce;

namespace SigningServer.Authenticode.Tests;

public class ManifestSignerTest
{
    private const string Manifest =
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\">\r\n  <assemblyIdentity name=\"a &amp; b\" publicKeyToken=\"0000000000000000\" />\r\n  <!-- comment -->\r\n</assembly>";

    private readonly XmlNamespaceManager _namespaces = new(new NameTable());

    public ManifestSignerTest()
    {
        _namespaces.AddNamespace("asm", "urn:schemas-microsoft-com:asm.v1");
        _namespaces.AddNamespace("asm2", "urn:schemas-microsoft-com:asm.v2");
        _namespaces.AddNamespace("ds", SignedXml.XmlDsigNamespaceUrl);
        _namespaces.AddNamespace("r", "urn:mpeg:mpeg21:2003:01-REL-R-NS");
        _namespaces.AddNamespace("as", "http://schemas.microsoft.com/windows/pki/2005/Authenticode");
    }

    [OneTimeSetUp]
    public void RegisterAlgorithms()
    {
#pragma warning disable SYSLIB0021 // SignedXml needs a type with a constructor
        CryptoConfig.AddAlgorithm(typeof(SHA256Managed), SignedXml.XmlDsigNamespaceUrl + "sha256");
#pragma warning restore SYSLIB0021
        CryptoConfig.AddAlgorithm(typeof(RsaSha256), SignedXml.XmlDsigNamespaceUrl + "rsa-sha256");
    }

    [Test]
    public async Task BothSignaturesAreValid()
    {
        var manifest = await SignAsync(Manifest);

        Verify(manifest, "/asm:assembly/ds:Signature");
        var license = Load(manifest.SelectSingleNode("//r:license", _namespaces)!.OuterXml);
        Verify(license, "/r:license/r:issuer/ds:Signature");
    }

    [Test]
    public async Task LicenseDescribesTheManifest()
    {
        var manifest = await SignAsync(Manifest);

        var information = (XmlElement)manifest.SelectSingleNode("//as:ManifestInformation", _namespaces)!;
        var digest = Convert.FromBase64String(manifest.SelectSingleNode("/asm:assembly/ds:Signature/ds:SignedInfo//ds:DigestValue", _namespaces)!.InnerText);
        information.GetAttribute("Hash").Should().Be(Convert.ToHexStringLower(digest.Reverse().ToArray()));
        var identity = (XmlElement)information.SelectSingleNode("as:assemblyIdentity", _namespaces)!;
        identity.GetAttribute("name").Should().Be("a & b");
        identity.GetAttribute("publicKeyToken").Should().Be(((XmlElement)manifest.SelectSingleNode("//asm:assemblyIdentity", _namespaces)!).GetAttribute("publicKeyToken")).And.NotBe("0000000000000000");
        manifest.SelectSingleNode("//as:X509SubjectName", _namespaces)!.InnerText.Should().Be(TestCertificates.Rsa.Subject);
        manifest.SelectNodes("//ds:X509Certificate", _namespaces)!.Cast<XmlNode>().Select(c => c.InnerText)
            .Should().Equal(Convert.ToBase64String(TestCertificates.Rsa.RawData));
    }

    [Test]
    public async Task PublisherIsIdentifiedByTheKeyOfTheIssuer()
    {
        var manifest = await SignAsync(Manifest);

        var publisher = (XmlElement)manifest.SelectSingleNode("/asm:assembly/asm2:publisherIdentity", _namespaces)!;
        publisher.GetAttribute("name").Should().Be(TestCertificates.Rsa.Subject);
        publisher.GetAttribute("issuerKeyHash").Should().Be(Convert.ToHexStringLower(SHA1.HashData(TestCertificates.Root.GetRSAPublicKey()!.ExportRSAPublicKey())));
        publisher.NextSibling.Should().BeSameAs(manifest.DocumentElement!.LastChild);
    }

    /// <summary>
    /// The file was signed on Windows with the self-signed certificate which it contains.
    /// </summary>
    [Test]
    public async Task KeysAreIdentifiedAsOnWindows()
    {
        var signed = Load(await File.ReadAllTextAsync(GetTestFile("signed", "*.application")));
        using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(signed.SelectSingleNode("//ds:X509Certificate", _namespaces)!.InnerText));

        StrongName.GetPublicKeyToken(certificate.GetRSAPublicKey()!.ExportParameters(false))
            .Should().Be(((XmlElement)signed.SelectSingleNode("/asm:assembly/asm:assemblyIdentity", _namespaces)!).GetAttribute("publicKeyToken"));
        StrongName.GetKeyHash(certificate)
            .Should().Be(((XmlElement)signed.SelectSingleNode("/asm:assembly/asm2:publisherIdentity", _namespaces)!).GetAttribute("issuerKeyHash"));
    }

    [Test]
    public async Task ExistingSignatureIsReplaced([Values("application", "manifest")] string extension)
    {
        var manifest = await SignAsync(await File.ReadAllTextAsync(GetTestFile("signed", "*." + extension)));

        manifest.SelectNodes("/asm:assembly/ds:Signature", _namespaces)!.Count.Should().Be(1);
        manifest.SelectNodes("/asm:assembly/asm2:publisherIdentity", _namespaces)!.Count.Should().Be(1);
        Verify(manifest, "/asm:assembly/ds:Signature");
    }

    [Test]
    public void PublicKeyTokenIsTheOneOfAssemblies()
    {
        var assembly = typeof(object).Assembly.GetName();
        var key = assembly.GetPublicKey()!;

        StrongName.GetPublicKeyToken(new RSAParameters { Exponent = [1, 0, 1], Modulus = key[32..].Reverse().ToArray() })
            .Should().Be(Convert.ToHexStringLower(assembly.GetPublicKeyToken()!));
    }

    [Test]
    public async Task TimestampCoversTheSignatureOfThePublisher()
    {
        var authority = new TestTimestampAuthority();

        var manifest = await SignAsync(Manifest, new Rfc3161TimestampServer(authority.CreateClient(), TestTimestampAuthority.Address));

        var value = Convert.FromBase64String(manifest.SelectSingleNode("//r:issuer/ds:Signature/ds:SignatureValue", _namespaces)!.InnerText);
        var timestamp = Convert.FromBase64String(manifest.SelectSingleNode("//r:issuer/ds:Signature/ds:Object/as:Timestamp", _namespaces)!.InnerText);
        Rfc3161TimestampToken.TryDecode(timestamp, out var token, out _).Should().BeTrue();
        token!.VerifySignatureForData(value, out _).Should().BeTrue();
        Verify(Load(manifest.SelectSingleNode("//r:license", _namespaces)!.OuterXml), "/r:license/r:issuer/ds:Signature");
    }

    [Test]
    public async Task RemovingTheSignatureKeepsTheManifest()
    {
        var manifest = await SignAsync(Manifest);
        var token = ((XmlElement)manifest.SelectSingleNode("//asm:assemblyIdentity", _namespaces)!).GetAttribute("publicKeyToken");

        ManifestSigner.RemoveSignature(manifest);

        manifest.OuterXml.Should().Be(Load(Manifest.Replace("0000000000000000", token)).OuterXml);
    }

    [Test]
    public async Task OtherFilesAreRejected()
    {
        foreach (var xml in new[] { "<assembly/>", "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\"/>", Manifest.Replace("publicKeyToken", "other") })
        {
            var sign = () => SignAsync(xml);
            await sign.Should().ThrowAsync<InvalidDataException>().WithMessage("*not a ClickOnce manifest*");
        }
    }

    [Test]
    public async Task CertificatesAreChecked()
    {
        var wrongKey = () => new ManifestSigner(TestCertificates.Rsa, TestCertificates.Root.GetRSAPrivateKey()!, [TestCertificates.Root]).SignAsync(Load(Manifest), default);
        var noIssuer = () => new ManifestSigner(TestCertificates.Rsa, TestCertificates.Rsa.GetRSAPrivateKey()!, []).SignAsync(Load(Manifest), default);

        await wrongKey.Should().ThrowAsync<CryptographicException>().WithMessage("*does not belong*");
        await noIssuer.Should().ThrowAsync<CryptographicException>().WithMessage("*issuer*not found*");
    }

    private static async Task<XmlDocument> SignAsync(string xml, ITimestampServer? timestampServer = null)
    {
        var manifest = Load(xml);
        await new ManifestSigner(TestCertificates.Rsa, TestCertificates.Rsa.GetRSAPrivateKey()!, [TestCertificates.Root]) { TimestampServer = timestampServer }
            .SignAsync(manifest, default);
        return Load(manifest.OuterXml);
    }

    private void Verify(XmlDocument document, string signature)
    {
        var signedXml = new SignedXml(document);
        signedXml.LoadXml((XmlElement)document.SelectSingleNode(signature, _namespaces)!);
        signedXml.SafeCanonicalizationMethods.Add(SignedXml.XmlDsigExcC14NTransformUrl);
        signedXml.CheckSignature().Should().BeTrue();
    }

    private static XmlDocument Load(string xml)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(xml.TrimStart('\uFEFF'));
        return document;
    }

    private static string GetTestFile(string directory, string pattern) =>
        Directory.EnumerateFiles(Path.Combine(TestContext.CurrentContext.TestDirectory, "TestFiles", directory), pattern).Single();

    /// <summary>
    /// The algorithm of the signatures for <see cref="SignedXml"/>, which does not know its name.
    /// </summary>
    public class RsaSha256 : SignatureDescription
    {
        public RsaSha256()
        {
            KeyAlgorithm = typeof(RSA).AssemblyQualifiedName;
            DigestAlgorithm = SignedXml.XmlDsigNamespaceUrl + "sha256";
        }

        public override AsymmetricSignatureDeformatter CreateDeformatter(AsymmetricAlgorithm key)
        {
            var deformatter = new RSAPKCS1SignatureDeformatter(key);
            deformatter.SetHashAlgorithm("SHA256");
            return deformatter;
        }
    }
}
