using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Android.Jar;
using SigningServer.Android.Zip;

namespace SigningServer.Android.Tests;

/// <summary>
/// Compares the v1 signature of APKs byte by byte with the output of the official <c>apksigner</c>.
/// </summary>
[Parallelizable(ParallelScope.Children)]
public class ApkSignatureV1ReferenceTest
{
    private string _root = null!;
    private TestPki _pki = null!;
    private string _keyFile = null!;
    private string _certificateFile = null!;

    [OneTimeSetUp]
    public void Setup()
    {
        _root = Directory.CreateTempSubdirectory("signingserver-apk-").FullName;
        _pki = new TestPki(_root);
        _keyFile = Path.Combine(_root, "key.pk8");
        _certificateFile = Path.Combine(_root, "key.pem");
        File.WriteAllBytes(_keyFile, _pki.Rsa.GetRSAPrivateKey()!.ExportPkcs8PrivateKey());
        File.WriteAllText(_certificateFile, _pki.Rsa.ExportCertificatePem());
    }

    [OneTimeTearDown]
    public void Cleanup()
    {
        _pki?.Dispose();
        Directory.Delete(_root, true);
    }

    [Test]
    public async Task Signature_EqualsApkSigner(
        [Values("unsigned/Unsigned-aligned.apk", "unsigned/Unsigned-unaligned.apk",
            "unsigned/Unsigned-unaligned-minsdk-24.apk", "signed/Signed-aligned.apk")] string file,
        [Values] bool withNewerSchemes)
    {
        var input = Path.Combine(TestContext.CurrentContext.TestDirectory, "TestFiles", file);
        var official = Path.Combine(_root, $"{Guid.NewGuid():N}.apk");
        var newerSchemes = withNewerSchemes ? "true" : "false";
        var (exitCode, toolOutput) = ReferenceTools.ApkSigner("sign", "--key", _keyFile, "--cert", _certificateFile,
            "--min-sdk-version", "21", "--v1-signing-enabled", "true", "--v2-signing-enabled", newerSchemes,
            "--v3-signing-enabled", newerSchemes, "--v4-signing-enabled", "false", "--v1-signer-name", "TEST",
            "--out", official, input);
        exitCode.Should().Be(0, toolOutput);
        var expectedSignatureFile = Read(official, "META-INF/TEST.SF");

        using var reader = new ZipReader(input);
        var digests = reader.Entries
            .Where(e => !e.IsDirectory && !JarSignature.IsSignatureRelated(e.Name))
            .Select(e => new KeyValuePair<string, byte[]>(e.Name, SHA256.HashData(reader.ReadContent(e))))
            .ToList();
        var sourceManifest = reader.Entries.FirstOrDefault(e => e.Name == JarSignature.ManifestName);
        var (manifest, signatureFile) = JarSignature.Create(
            sourceManifest == null ? null : reader.ReadContent(sourceManifest), digests,
            new JarSignatureOptions
            {
                HashAlgorithm = HashAlgorithmName.SHA256,
                CreatedBy = JarManifest.Parse(expectedSignatureFile).Main["Created-By"]!,
                IsApk = true,
                ApkSchemeIds = withNewerSchemes ? [2, 3] : []
            });

        Encoding.UTF8.GetString(manifest).Should().Be(Encoding.UTF8.GetString(Read(official, JarSignature.ManifestName)));
        Encoding.UTF8.GetString(signatureFile).Should().Be(Encoding.UTF8.GetString(expectedSignatureFile));

        var block = await JarSignatureBlock.CreateAsync(signatureFile, _pki.Rsa, [], _pki.Rsa.GetRSAPrivateKey()!,
            HashAlgorithmName.SHA256, null, CancellationToken.None);
        SignatureOf(block).Should().Equal(SignatureOf(Read(official, "META-INF/TEST.RSA")));
    }

    private static byte[] SignatureOf(byte[] block)
    {
        var cms = new SignedCms();
        cms.Decode(block);
        cms.SignerInfos[0].SignedAttributes.Count.Should().Be(0);
        return cms.SignerInfos[0].GetSignature();
    }

    private static byte[] Read(string file, string entry)
    {
        using var archive = ZipFile.OpenRead(file);
        using var stream = archive.GetEntry(entry)!.Open();
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return memory.ToArray();
    }
}
