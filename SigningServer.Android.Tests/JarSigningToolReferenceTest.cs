using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Core;

namespace SigningServer.Android.Tests;

/// <summary>
/// Signs files with our implementation and lets the JDK judge the result.
/// </summary>
[Parallelizable(ParallelScope.Children)]
public class JarSigningToolReferenceTest
{
    private string _root = null!;
    private TestPki _pki = null!;

    [OneTimeSetUp]
    public void CreatePki()
    {
        _root = Directory.CreateTempSubdirectory("signingserver-jar-").FullName;
        _pki = new TestPki(_root);
    }

    [OneTimeTearDown]
    public void Cleanup()
    {
        _pki?.Dispose();
        Directory.Delete(_root, true);
    }

    [Test]
    public async Task Signed_IsAccepted(
        [Values("RSA", "RSA4096", "P256", "P384")] string key,
        [Values("SHA256", "SHA384", "SHA512")] string hashAlgorithm)
    {
        var signed = await SignAsync(JarBuilder.Create(NewFile("jar")), Certificate(key), hashAlgorithm);

        var output = AssertVerifies(signed);
        var digestName = hashAlgorithm.Insert(3, "-");
        output.Should().Contain($"Digest algorithm: {digestName}");
        output.Should().Contain($"Signature algorithm: {hashAlgorithm}with");
        JarBuilder.ReadText(signed, "META-INF/MANIFEST.MF").Should().Contain($"{digestName}-Digest: ");
    }

    [Test]
    public async Task DsaCertificate_IsAccepted()
    {
        var keyStore = NewFile("p12");
        var (exitCode, output) = ReferenceTools.KeyTool("-genkeypair", "-alias", "dsa", "-keyalg", "DSA", "-keysize", "2048",
            "-dname", "CN=Example Corp DSA", "-keystore", keyStore, "-storetype", "PKCS12", "-storepass", TestPki.Password);
        exitCode.Should().Be(0, output);
        using var certificate = X509CertificateLoader.LoadPkcs12FromFile(keyStore, TestPki.Password);

        var signed = await SignAsync(JarBuilder.Create(NewFile("jar")), certificate, privateKey: certificate.GetDSAPrivateKey());

        (exitCode, output) = ReferenceTools.JarSigner("-verify", "-verbose:all", "-certs", "-keystore", keyStore,
            "-storepass", TestPki.Password, signed);
        exitCode.Should().Be(0, output);
        output.Should().Contain("jar verified").And.Contain("Signature algorithm: SHA256withDSA");
        (await new JarSigningTool().IsFileSignedAsync(signed, CancellationToken.None)).Should().BeTrue();
    }

    [Test]
    public async Task Sha1_IsAcceptedWhenAllowedByPolicy()
    {
        try
        {
            _pki.Rsa.GetRSAPrivateKey()!.SignData([], HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            Assert.Ignore("SHA-1 signatures are disabled by the crypto policy of this system");
        }

        var signed = await SignAsync(JarBuilder.Create(NewFile("jar")), _pki.Rsa, "SHA1");

        var policy = NewFile("properties");
        await File.WriteAllTextAsync(policy, "jdk.jar.disabledAlgorithms=MD2\njdk.security.legacyAlgorithms=MD2\njdk.certpath.disabledAlgorithms=MD2\n");
        AssertVerifies(signed, $"-J-Djava.security.properties={policy}");
    }

    [Test]
    public async Task ModifiedAfterSigning_IsRejected()
    {
        var signed = await SignAsync(JarBuilder.Create(NewFile("jar")), _pki.Rsa);
        using (var archive = ZipFile.Open(signed, ZipArchiveMode.Update))
        {
            archive.GetEntry("com/example/data.bin")!.Delete();
            JarBuilder.Add(archive, "com/example/data.bin", "stored c0ntent");
        }

        Verify(signed).ExitCode.Should().NotBe(0);
    }

    [Test]
    public async Task Chain_IsEmbeddedWithoutRoot()
    {
        var signed = await SignAsync(JarBuilder.Create(NewFile("jar")), _pki.Rsa);

        AssertVerifies(signed);
        var cms = new System.Security.Cryptography.Pkcs.SignedCms();
        cms.Decode(ReadBytes(signed, e => e.EndsWith(".RSA")));
        cms.Certificates.Select(c => c.Subject).Should()
            .BeEquivalentTo(_pki.Rsa.Subject, _pki.Issuing.Subject);
    }

    [Test]
    public async Task Timestamp_IsEmbedded([Values("RSA", "P256")] string key)
    {
        using var server = new TestTimestampServer(_pki.Timestamping);
        var signed = await SignAsync(JarBuilder.Create(NewFile("jar")), Certificate(key), timestampServer: server.Url);

        server.RequestCount.Should().Be(1);
        AssertVerifies(signed).Should().Contain("Timestamped by \"CN=Example TSA\"")
            .And.NotContain("do not include a timestamp");
    }

    [Test]
    public async Task Timestamp_IsRetried()
    {
        using var server = new TestTimestampServer(_pki.Timestamping) { FailingRequests = 1 };
        var signed = await SignAsync(JarBuilder.Create(NewFile("jar")), _pki.Rsa, timestampServer: server.Url);

        server.RequestCount.Should().Be(2);
        AssertVerifies(signed).Should().Contain("Timestamped by");
    }

    [Test]
    public async Task Timestamp_FailureFailsSigningAndLeavesNoOutput()
    {
        using var server = new TestTimestampServer(_pki.Timestamping) { FailingRequests = int.MaxValue };
        var input = JarBuilder.Create(NewFile("jar"));

        var action = () => SignAsync(input, _pki.Rsa, timestampServer: server.Url);

        await action.Should().ThrowAsync<Exception>();
        File.Exists(input + ".signed").Should().BeFalse();
    }

    [Test]
    public async Task Resign_ReplacesSignatureOfJarSigner()
    {
        var jar = SignWithJarSigner(JarBuilder.Create(NewFile("jar")), _pki.EcP256, "-digestalg", "SHA-512");
        var signed = await SignAsync(jar, _pki.Rsa, overwrite: true);

        AssertVerifies(signed).Should().NotContain("P256");
        using var archive = ZipFile.OpenRead(signed);
        archive.Entries.Count(e => e.FullName.EndsWith(".SF")).Should().Be(1);
        JarBuilder.ReadText(signed, "META-INF/MANIFEST.MF").Should().NotContain("SHA-512");
    }

    [Test]
    public async Task JarSigner_CanAddSecondSignature()
    {
        var signed = await SignAsync(JarBuilder.Create(NewFile("jar")), _pki.Rsa);
        AssertVerifies(SignWithJarSigner(signed, _pki.EcP256, "-digestalg", "SHA-256"));
    }

    [Test]
    public async Task IsFileSigned_DetectsAllKeyTypes([Values("RSA", "P256")] string key)
    {
        var unsigned = JarBuilder.Create(NewFile("jar"));
        var tool = new JarSigningTool();
        (await tool.IsFileSignedAsync(unsigned, CancellationToken.None)).Should().BeFalse();

        var signed = SignWithJarSigner(unsigned, Certificate(key));
        (await tool.IsFileSignedAsync(signed, CancellationToken.None)).Should().BeTrue();
    }

    [Test]
    public async Task Manifest_AttributesArePreserved()
    {
        var jar = JarBuilder.Create(NewFile("jar"),
            "Manifest-Version: 1.0\nZeta: z\nAlpha: a\n\nName: com/example/\nSealed: true\n\nName: com/example/Main.class\nJava-Bean: true\n\n");
        var signed = await SignAsync(jar, _pki.Rsa);

        AssertVerifies(signed);
        var manifest = JarBuilder.ReadText(signed, "META-INF/MANIFEST.MF");
        manifest.Should().Contain("Zeta: z").And.Contain("Alpha: a").And.Contain("Sealed: true").And.Contain("Java-Bean: true");
    }

    [Test]
    public async Task Manifest_IsReadableByStreamingReaders()
    {
        var signed = await SignAsync(JarBuilder.Create(NewFile("jar")), _pki.Rsa);

        using var archive = ZipFile.OpenRead(signed);
        archive.Entries.Select(e => e.FullName).Take(3).Should()
            .Equal("META-INF/MANIFEST.MF", "META-INF/EXAMPLE_.SF", "META-INF/EXAMPLE_.RSA");
    }

    [Test]
    public async Task MissingManifest_IsCreated()
    {
        AssertVerifies(await SignAsync(JarBuilder.Create(NewFile("jar"), null), _pki.Rsa));
    }

    [Test]
    public async Task UnusualEntryNames_AreAccepted()
    {
        var jar = JarBuilder.Create(NewFile("jar"), addEntries: archive =>
        {
            JarBuilder.Add(archive, "dir/", "");
            JarBuilder.Add(archive, "empty.txt", "");
            JarBuilder.Add(archive, "ünïcödé/日本語-😀.txt", "unicode");
            JarBuilder.Add(archive, string.Join('/', Enumerable.Repeat("ein-länger-name", 20)) + ".txt", "long");
            JarBuilder.Add(archive, "META-INF/services/com.example.Service", "impl");
            JarBuilder.Add(archive, "META-INF/versions/11/com/example/Main.class", "v11");
        });

        AssertVerifies(await SignAsync(jar, _pki.Rsa));
    }

    [Test]
    public async Task ManyEntries_AreAccepted()
    {
        var jar = JarBuilder.Create(NewFile("jar"), addEntries: archive =>
        {
            for (var i = 0; i < 66000; i++)
            {
                archive.CreateEntry($"e/{i}", CompressionLevel.NoCompression).Open().Dispose();
            }
        });

        AssertVerifies(await SignAsync(jar, _pki.Rsa), verbose: false);
    }

    [Test]
    public async Task ExecutablePrefix_IsPreserved()
    {
        var jar = JarBuilder.Create(NewFile("jar"));
        var script = "#!/bin/sh\nexec java -jar \"$0\"\n"u8.ToArray();
        await File.WriteAllBytesAsync(jar, [..script, ..await File.ReadAllBytesAsync(jar)]);

        var signed = await SignAsync(jar, _pki.Rsa);

        (await File.ReadAllBytesAsync(signed)).Take(script.Length).Should().Equal(script);
        AssertVerifies(signed);
    }

    [Test]
    public async Task HardwareAndRemoteKeys_AreSupported([Values("RSA", "P256")] string key)
    {
        var certificate = Certificate(key);
        AsymmetricAlgorithm privateKey = key == "RSA"
            ? new HashOnlyRsa(certificate.GetRSAPrivateKey()!)
            : new HashOnlyEcDsa(certificate.GetECDsaPrivateKey()!);
        using var publicOnly = X509CertificateLoader.LoadCertificate(certificate.RawData);

        AssertVerifies(await SignAsync(JarBuilder.Create(NewFile("jar")), publicOnly, privateKey: privateKey));
    }

    [TestCase("unsigned", "Unsigned.jar")]
    [TestCase("signed", "Signed.jar")]
    [TestCase("unsigned", "Unsigned.aab")]
    [TestCase("signed", "Signed.aab")]
    public async Task RealFiles_AreAccepted(string folder, string name)
    {
        var file = NewFile(Path.GetExtension(name)[1..]);
        File.Copy(Path.Combine(TestContext.CurrentContext.TestDirectory, "TestFiles", folder, name), file);

        AssertVerifies(await SignAsync(file, _pki.Rsa, overwrite: true), verbose: false);
    }

    private X509Certificate2 Certificate(string key) => key switch
    {
        "RSA" => _pki.Rsa,
        "RSA4096" => _pki.Rsa4096,
        "P256" => _pki.EcP256,
        "P384" => _pki.EcP384,
        _ => throw new ArgumentOutOfRangeException(nameof(key))
    };

    private string NewFile(string extension) => Path.Combine(_root, $"{Guid.NewGuid():N}.{extension}");

    private static async Task<string> SignAsync(string file, X509Certificate2 certificate, string? hashAlgorithm = null,
        string timestampServer = "", bool overwrite = false, AsymmetricAlgorithm? privateKey = null)
    {
        privateKey ??= certificate.GetRSAPrivateKey() ?? (AsymmetricAlgorithm?)certificate.GetECDsaPrivateKey();
        var response = await new JarSigningTool().SignFileAsync(new SignFileRequest(file,
            new Lazy<ValueTask<X509Certificate2>>(() => ValueTask.FromResult(certificate)),
            new Lazy<ValueTask<AsymmetricAlgorithm>>(() => ValueTask.FromResult(privateKey!)),
            Path.GetFileName(file), timestampServer, hashAlgorithm, overwrite), CancellationToken.None);
        response.Status.Should().BeOneOf(SignFileResponseStatus.FileSigned, SignFileResponseStatus.FileResigned);
        return response.ResultFiles!.Single().OutputFilePath;
    }

    private string SignWithJarSigner(string jar, X509Certificate2 certificate, params string[] options)
    {
        var keyStore = _pki.ExportKeyStore(certificate, NewFile("p12"));
        var (_, aliases) = ReferenceTools.KeyTool("-list", "-keystore", keyStore, "-storepass", TestPki.Password);
        var alias = aliases.Split('\n').First(l => l.Contains("PrivateKeyEntry")).Split(',')[0];
        var signed = NewFile("jar");
        var (exitCode, output) = ReferenceTools.JarSigner(["-keystore", keyStore, "-storepass", TestPki.Password,
            "-sigfile", "OTHER", ..options, "-signedjar", signed, jar, alias]);
        exitCode.Should().Be(0, output);
        return signed;
    }

    private (int ExitCode, string Output) Verify(string jar, params string[] options)
    {
        var (exitCode, output) = ReferenceTools.JarSigner(["-verify", "-strict", "-keystore", _pki.TrustStorePath,
            "-storepass", TestPki.Password, ..options, jar]);

        // The key store contains only the root CA, not the signer itself.
        const int notSignedByAlias = 32;
        return (exitCode & ~notSignedByAlias, output);
    }

    private string AssertVerifies(string jar, string? option = null, bool verbose = true)
    {
        string[] options = verbose ? ["-verbose:all", "-certs"] : [];
        var (exitCode, output) = Verify(jar, option == null ? options : [option, ..options]);
        output.Should().Contain("jar verified");
        exitCode.Should().Be(0, output);
        return output;
    }

    private static byte[] ReadBytes(string jar, Func<string, bool> filter)
    {
        using var archive = ZipFile.OpenRead(jar);
        using var stream = archive.Entries.Single(e => filter(e.FullName)).Open();
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return memory.ToArray();
    }

    /// <summary>Behaves like the remote and HSM backed keys, which only offer signing of hashes.</summary>
    private sealed class HashOnlyRsa(RSA key) : RSA
    {
        public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding) =>
            key.SignHash(hash, hashAlgorithm, padding);

        public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding) =>
            key.VerifyHash(hash, signature, hashAlgorithm, padding);

        public override RSAParameters ExportParameters(bool includePrivateParameters) =>
            includePrivateParameters ? throw new CryptographicException("not exportable") : key.ExportParameters(false);

        public override void ImportParameters(RSAParameters parameters) => throw new NotSupportedException();

        protected override byte[] HashData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm) =>
            CryptographicOperations.HashData(hashAlgorithm, data.AsSpan(offset, count));
    }

    private sealed class HashOnlyEcDsa(ECDsa key) : ECDsa
    {
        public override byte[] SignHash(byte[] hash) => key.SignHash(hash);
        public override bool VerifyHash(byte[] hash, byte[] signature) => key.VerifyHash(hash, signature);

        public override ECParameters ExportParameters(bool includePrivateParameters) =>
            includePrivateParameters ? throw new CryptographicException("not exportable") : key.ExportParameters(false);

        protected override byte[] HashData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm) =>
            CryptographicOperations.HashData(hashAlgorithm, data.AsSpan(offset, count));
    }
}
