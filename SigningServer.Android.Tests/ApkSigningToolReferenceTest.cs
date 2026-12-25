using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Android.Apk;
using SigningServer.Android.Zip;
using SigningServer.Core;

namespace SigningServer.Android.Tests;

/// <summary>
/// Compares the signatures of APKs with the output of the official <c>apksigner</c> and lets it judge ours.
/// </summary>
[Parallelizable(ParallelScope.Children)]
public class ApkSigningToolReferenceTest
{
    private const string Aligned = "unsigned/Unsigned-aligned.apk";
    private const string Unaligned = "unsigned/Unsigned-unaligned.apk";
    private const string MinSdk24 = "unsigned/Unsigned-unaligned-minsdk-24.apk";

    private string _root = null!;
    private TestPki _pki = null!;

    [OneTimeSetUp]
    public void Setup()
    {
        _root = Directory.CreateTempSubdirectory("signingserver-apk-").FullName;
        _pki = new TestPki(_root);
        foreach (var certificate in new[] { _pki.Rsa, _pki.Rsa4096, _pki.EcP256, _pki.EcP384 })
        {
            File.WriteAllBytes(KeyFile(certificate), PrivateKey(certificate).ExportPkcs8PrivateKey());
            File.WriteAllText(CertificateFile(certificate), certificate.ExportCertificatePem());
        }
    }

    [OneTimeTearDown]
    public void Cleanup()
    {
        _pki?.Dispose();
        Directory.Delete(_root, true);
    }

    /// <summary>
    /// The layout of the ZIP can differ, therefore our signature is created for the content of the official file.
    /// </summary>
    [Test]
    public void SigningBlockAndV4Signature_EqualApkSigner(
        [Values(Aligned, MinSdk24)] string file,
        [Values("RSA", "RSA4096")] string key,
        [Values(0, 28, 33, 34)] int rotationMinSdkVersion)
    {
        var current = Certificate(key);
        var official = NewFile("apk");
        ApkSigningPlan plan;
        if (rotationMinSdkVersion == 0)
        {
            RunApkSigner(["sign", "--v4-signing-enabled", "true", "--out", official, ..KeyArguments(current), TestFile(file)]);
            plan = ApkSigningPlan.Create(Key(current));
        }
        else
        {
            var oldest = key == "RSA" ? _pki.Rsa4096 : _pki.Rsa;
            var lineage = CreateLineage(oldest, current);
            RunApkSigner(["sign", "--v4-signing-enabled", "true", "--out", official,
                "--rotation-min-sdk-version", rotationMinSdkVersion.ToString(), "--lineage", lineage,
                ..KeyArguments(oldest), "--next-signer", ..KeyArguments(current), TestFile(file)]);
            plan = ApkSigningPlan.Create(Key(current), [Key(oldest)], SigningCertificateLineage.ReadFile(lineage),
                rotationMinSdkVersion, 21);
        }

        var bytes = File.ReadAllBytes(official);
        using var reader = new ZipReader(official);
        var directoryOffset = (int)reader.CentralDirectoryOffset;
        var blockLength = (int)BitConverter.ToInt64(bytes, directoryOffset - 24) + 8;
        var blockOffset = directoryOffset - blockLength;
        var endOffset = bytes.Length - ZipReader.EndSize - reader.Comment.Length;
        var end = bytes[endOffset..];
        BinaryPrimitives.WriteInt32LittleEndian(end.AsSpan(16), blockOffset);

        using var handle = File.OpenHandle(official);
        byte[] GetDigest(HashAlgorithmName hashAlgorithm) => ApkContentDigest.ComputeChunked(handle, blockOffset,
            bytes[directoryOffset..endOffset], end, hashAlgorithm, CancellationToken.None);

        ApkSigningBlock.Create(plan, GetDigest).Should().Equal(bytes[blockOffset..directoryOffset]);
        ApkSignatureV4.Create(handle, plan, GetDigest, CancellationToken.None).Should()
            .Equal(File.ReadAllBytes(official + ".idsig"));
    }

    [Test]
    public void CreatedLineage_EqualsApkSigner()
    {
        var expected = SigningCertificateLineage.ReadFile(CreateLineage(_pki.Rsa, _pki.Rsa4096)).Encode();
        SigningCertificateLineage.Create([Key(_pki.Rsa), Key(_pki.Rsa4096)]).Encode().Should().Equal(expected);
    }

    [Test]
    public async Task Signed_IsAcceptedForAllSchemes(
        [Values(MinSdk24, "signed/Signed-unaligned-minsdk-24.apk")] string file,
        [Values("RSA", "RSA4096", "P256", "P384")] string key)
    {
        var certificate = Certificate(key);
        var signed = await SignAsync(TestFile(file), certificate);

        AssertVerifies(signed).Should().Contain(Fingerprint(certificate));
        AssertAligned(signed);
    }

    [Test]
    public async Task SignedForOldAndroidVersions_IsAccepted(
        [Values(Aligned, Unaligned, "signed/Signed-aligned.apk")] string file,
        [Values("RSA", "RSA4096")] string key)
    {
        _pki.RequireSha1();
        var certificate = Certificate(key);
        var signed = await SignAsync(TestFile(file), certificate);

        AssertVerifies(signed, 16).Should().Contain(Fingerprint(certificate));
        AssertAligned(signed);
    }

    [Test]
    public async Task EcdsaForUnsupportedAndroidVersions_IsRejected()
    {
        await FluentActions.Awaiting(() => SignAsync(TestFile(Aligned), _pki.EcP256)).Should()
            .ThrowAsync<NotSupportedException>().WithMessage("*minSdkVersion 18*16*");
    }

    [Test]
    public async Task Rotated_UsesCertificateDependingOnAndroidVersion([Values("RSA", "P256")] string oldKey, [Values("RSA4096", "P384")] string newKey)
    {
        X509Certificate2 oldest = Certificate(oldKey), current = Certificate(newKey);
        var signed = await SignAsync(TestFile(MinSdk24), current, new AndroidSigningRotation([Identity(oldest)]));

        AssertVerifies(signed);
        CertificateUsedOn(signed, 18).Should().Be(Fingerprint(oldest));
        CertificateUsedOn(signed, 24).Should().Be(Fingerprint(oldest));
        CertificateUsedOn(signed, 32).Should().Be(Fingerprint(oldest));
        CertificateUsedOn(signed, 33).Should().Be(Fingerprint(current));
        CertificateUsedOn(signed, 36).Should().Be(Fingerprint(current));
    }

    [Test]
    public async Task Rotated_EarlierThanDefault_IsAccepted()
    {
        var signed = await SignAsync(TestFile(MinSdk24), _pki.Rsa4096,
            new AndroidSigningRotation([Identity(_pki.Rsa)]) { MinSdkVersion = 28 });

        AssertVerifies(signed);
        CertificateUsedOn(signed, 24).Should().Be(Fingerprint(_pki.Rsa));
        CertificateUsedOn(signed, 28).Should().Be(Fingerprint(_pki.Rsa4096));
    }

    [Test]
    public async Task RenewedCertificateWithSameKey_IsAccepted()
    {
        using var renewed = _pki.Renew(_pki.Rsa);
        var signed = await SignAsync(TestFile(MinSdk24), renewed, new AndroidSigningRotation([Identity(_pki.Rsa)]));

        AssertVerifies(signed);
        CertificateUsedOn(signed, 32).Should().Be(Fingerprint(_pki.Rsa));
        CertificateUsedOn(signed, 33).Should().Be(Fingerprint(renewed));
    }

    [Test]
    public async Task RotatedTwice_ContainsWholeHistory([Values] bool useLineageFile)
    {
        string? lineage = null;
        if (useLineageFile)
        {
            lineage = CreateLineage(_pki.Rsa, _pki.EcP256);
            RunApkSigner(["rotate", "--in", lineage, "--out", lineage, "--old-signer", ..KeyArguments(_pki.EcP256),
                "--new-signer", ..KeyArguments(_pki.Rsa4096)]);
        }

        SigningIdentity[] previous = useLineageFile ? [Identity(_pki.Rsa)] : [Identity(_pki.Rsa), Identity(_pki.EcP256)];
        var signed = await SignAsync(TestFile(MinSdk24), _pki.Rsa4096, new AndroidSigningRotation(previous) { LineageFile = lineage });

        AssertVerifies(signed);
        RunApkSigner(["lineage", "--in", signed, "--print-certs"]).Should()
            .Contain($"Signer #1 in lineage certificate SHA-256 digest: {Fingerprint(_pki.Rsa)}")
            .And.Contain($"Signer #2 in lineage certificate SHA-256 digest: {Fingerprint(_pki.EcP256)}")
            .And.Contain($"Signer #3 in lineage certificate SHA-256 digest: {Fingerprint(_pki.Rsa4096)}");
    }

    [Test]
    public async Task LineageOfOtherCertificates_IsRejected()
    {
        var rotation = new AndroidSigningRotation([Identity(_pki.Rsa)]) { LineageFile = CreateLineage(_pki.Rsa, _pki.EcP256) };
        var input = CopyTestFile(MinSdk24);

        await FluentActions.Awaiting(() => SignCopyAsync(input, _pki.Rsa4096, rotation)).Should()
            .ThrowAsync<InvalidOperationException>().WithMessage("*no rotation to the certificate*");
        File.Exists(input + ".signed").Should().BeFalse();
        File.Exists(input + ".idsig").Should().BeFalse();
    }

    [Test]
    public async Task RotationWithoutPreviousSigners_IsRejected()
    {
        await FluentActions.Awaiting(() => SignCopyAsync(CopyTestFile(MinSdk24), _pki.Rsa, new AndroidSigningRotation([])))
            .Should().ThrowAsync<InvalidOperationException>();
    }

    [Test]
    public void ModifiedLineage_IsRejected()
    {
        var file = CreateLineage(_pki.Rsa, _pki.Rsa4096);
        var bytes = File.ReadAllBytes(file);
        bytes[^300] ^= 1;
        File.WriteAllBytes(file, bytes);

        FluentActions.Invoking(() => SigningCertificateLineage.ReadFile(file)).Should().Throw<InvalidDataException>();
    }

    [Test]
    public async Task ResignedAfterJarSigner_KeepsLibrariesAlignedTo16Kb()
    {
        var unsigned = CreateApkWithLibraries();
        var keyStore = _pki.ExportKeyStore(_pki.EcP256, NewFile("p12"));
        var alias = ReferenceTools.KeyTool("-list", "-keystore", keyStore, "-storepass", TestPki.Password).Output
            .Split('\n').First(l => l.Contains("PrivateKeyEntry")).Split(',')[0];
        var jarSigned = NewFile("apk");
        ReferenceTools.JarSigner("-keystore", keyStore, "-storepass", TestPki.Password, "-sigfile", "OTHER",
            "-signedjar", jarSigned, unsigned, alias).ExitCode.Should().Be(0);
        var aligned = NewFile("apk");
        ReferenceTools.ZipAlign("-P", "16", "4", jarSigned, aligned).ExitCode.Should().Be(0);

        var signed = await SignAsync(aligned, _pki.Rsa);

        AssertVerifies(signed).Should().NotContain(Fingerprint(_pki.EcP256));
        AssertAligned(signed);
        using var archive = ZipFile.OpenRead(signed);
        archive.Entries.Select(e => e.FullName).Should().NotContain(n => n.Contains("OTHER"));
    }

    [Test]
    public async Task UnalignedLibraries_AreAligned()
    {
        var unsigned = CreateApkWithLibraries();
        ReferenceTools.ZipAlign("-c", "-P", "16", "4", unsigned).ExitCode.Should().NotBe(0);

        AssertAligned(await SignAsync(unsigned, _pki.Rsa));
    }

    /// <summary>
    /// Android can't verify the signature of APKs in the ZIP64 format, while apksigner creates and accepts them.
    /// </summary>
    [Test]
    public async Task TooManyFiles_AreRejected()
    {
        var apk = CopyTestFile(MinSdk24);
        using (var archive = ZipFile.Open(apk, ZipArchiveMode.Update))
        {
            for (var i = 0; i < 66000; i++)
            {
                archive.CreateEntry($"assets/{i}", CompressionLevel.NoCompression);
            }
        }

        await FluentActions.Awaiting(() => SignCopyAsync(apk, _pki.Rsa)).Should()
            .ThrowAsync<NotSupportedException>().WithMessage("*65534 files*");
        File.Exists(apk + ".signed").Should().BeFalse();
    }

    [Test]
    public async Task TooLargeExtraField_IsRejected()
    {
        var apk = CreateApkWithLibraries();
        ZipPatcher.InsertLocalExtra(apk, "lib/arm64-v8a/liba.so", 60000);

        await FluentActions.Awaiting(() => SignCopyAsync(apk, _pki.Rsa)).Should().ThrowAsync<InvalidDataException>();
    }

    [Test]
    public async Task HardwareAndRemoteKeys_AreSupported([Values("RSA", "P256")] string key)
    {
        var certificate = Certificate(key);
        AsymmetricAlgorithm Hide(X509Certificate2 c) => c.GetRSAPrivateKey() is { } rsa
            ? new HashOnlyRsa(rsa)
            : new HashOnlyEcDsa(c.GetECDsaPrivateKey()!);
        var previous = new SigningIdentity(new(() => ValueTask.FromResult(_pki.EcP384)), new(() => ValueTask.FromResult(Hide(_pki.EcP384))));

        var signed = await SignCopyAsync(CopyTestFile(MinSdk24), certificate, new AndroidSigningRotation([previous]), Hide(certificate));

        AssertVerifies(signed);
    }

    [Test]
    public async Task KeyOfOtherCertificate_IsRejected()
    {
        await FluentActions.Awaiting(() => SignCopyAsync(CopyTestFile(MinSdk24), _pki.Rsa, privateKey: _pki.Rsa4096.GetRSAPrivateKey()))
            .Should().ThrowAsync<CryptographicException>();
    }

    [TestCase("--v1-signing-enabled", "false", "--v3-signing-enabled", "false")]
    [TestCase("--v1-signing-enabled", "false", "--v2-signing-enabled", "false")]
    [TestCase("--v2-signing-enabled", "false", "--v3-signing-enabled", "false")]
    public async Task IsFileSigned_DetectsEverySingleScheme(params string[] options)
    {
        var tool = new AndroidApkSigningTool();
        (await tool.IsFileSignedAsync(TestFile(MinSdk24), CancellationToken.None)).Should().BeFalse();

        var signed = NewFile("apk");
        RunApkSigner(["sign", "--v4-signing-enabled", "false", "--min-sdk-version", "28", ..options, "--out", signed,
            ..KeyArguments(_pki.Rsa), TestFile(MinSdk24)]);
        (await tool.IsFileSignedAsync(signed, CancellationToken.None)).Should().BeTrue();
    }

    private static string AssertVerifies(string apk, int minSdkVersion = 18)
    {
        var output = RunApkSigner(["verify", "-v", "--print-certs", "--min-sdk-version", minSdkVersion.ToString(), "--v4-signature-file",
            Path.ChangeExtension(apk, null) + ".idsig", apk]);
        output.Should().Contain("Verified using v1 scheme (JAR signing): true")
            .And.Contain("Verified using v2 scheme (APK Signature Scheme v2): true")
            .And.Contain("Verified using v3 scheme (APK Signature Scheme v3): true")
            .And.Contain("Verified using v4 scheme (APK Signature Scheme v4): true");
        return output;
    }

    private static void AssertAligned(string apk)
    {
        var (exitCode, output) = ReferenceTools.ZipAlign("-c", "-v", "-P", "16", "4", apk);
        exitCode.Should().Be(0, output);
    }

    private static string CertificateUsedOn(string apk, int sdkVersion)
    {
        var output = RunApkSigner(["verify", "--print-certs", "--min-sdk-version", sdkVersion.ToString(),
            "--max-sdk-version", sdkVersion.ToString(), apk]);
        return output.Split('\n')
            .Where(l => l.Contains("certificate SHA-256 digest: "))
            .Where(l => Regex.Match(l, @"minSdkVersion=(\d+).*maxSdkVersion=(\d+)") is not { Success: true } range ||
                        int.Parse(range.Groups[1].Value) <= sdkVersion && sdkVersion <= int.Parse(range.Groups[2].Value))
            .Select(l => l.Split(' ')[^1].Trim())
            .Distinct().Should().ContainSingle(output).Subject;
    }

    private static string RunApkSigner(string[] arguments)
    {
        var (exitCode, output) = ReferenceTools.ApkSigner(arguments);
        exitCode.Should().Be(0, output);
        return output;
    }

    private string CreateLineage(X509Certificate2 oldest, X509Certificate2 current)
    {
        var lineage = NewFile("lineage");
        RunApkSigner(["rotate", "--out", lineage, "--old-signer", ..KeyArguments(oldest), "--new-signer", ..KeyArguments(current)]);
        return lineage;
    }

    private string CreateApkWithLibraries()
    {
        var apk = CopyTestFile(MinSdk24);
        using var archive = ZipFile.Open(apk, ZipArchiveMode.Update);
        JarBuilder.Add(archive, "lib/arm64-v8a/liba.so", new string('a', 50001), CompressionLevel.NoCompression);
        JarBuilder.Add(archive, "lib/arm64-v8a/libb.so", new string('b', 30001), CompressionLevel.NoCompression);
        return apk;
    }

    private string[] KeyArguments(X509Certificate2 certificate) =>
        ["--key", KeyFile(certificate), "--cert", CertificateFile(certificate)];

    private string KeyFile(X509Certificate2 certificate) => Path.Combine(_root, certificate.Thumbprint + ".pk8");
    private string CertificateFile(X509Certificate2 certificate) => Path.Combine(_root, certificate.Thumbprint + ".pem");
    private string NewFile(string extension) => Path.Combine(_root, $"{Guid.NewGuid():N}.{extension}");

    private static string TestFile(string file) => Path.Combine(TestContext.CurrentContext.TestDirectory, "TestFiles", file);

    private string CopyTestFile(string file)
    {
        var copy = NewFile("apk");
        File.Copy(TestFile(file), copy);
        return copy;
    }

    private Task<string> SignAsync(string file, X509Certificate2 certificate, AndroidSigningRotation? rotation = null)
    {
        var copy = NewFile("apk");
        File.Copy(file, copy);
        return SignCopyAsync(copy, certificate, rotation);
    }

    private static async Task<string> SignCopyAsync(string file, X509Certificate2 certificate, AndroidSigningRotation? rotation = null,
        AsymmetricAlgorithm? privateKey = null)
    {
        var identity = Identity(certificate);
        var response = await new AndroidApkSigningTool().SignFileAsync(new SignFileRequest(file, identity.Certificate,
            privateKey == null ? identity.PrivateKey : new(() => ValueTask.FromResult(privateKey)), Path.GetFileName(file), "", null, true)
        {
            AndroidRotation = rotation
        }, CancellationToken.None);
        response.Status.Should().BeOneOf(SignFileResponseStatus.FileSigned, SignFileResponseStatus.FileResigned);
        response.ResultFiles!.Select(f => f.OutputFilePath).Should().Equal(file + ".signed", file + ".idsig");
        return file + ".signed";
    }

    private static SigningIdentity Identity(X509Certificate2 certificate) => new(
        new(() => ValueTask.FromResult(certificate)), new(() => ValueTask.FromResult(PrivateKey(certificate))));

    private static ApkSignerKey Key(X509Certificate2 certificate) => new(certificate, PrivateKey(certificate));

    private static AsymmetricAlgorithm PrivateKey(X509Certificate2 certificate) =>
        certificate.GetRSAPrivateKey() ?? (AsymmetricAlgorithm)certificate.GetECDsaPrivateKey()!;

    private static string Fingerprint(X509Certificate2 certificate) =>
        Convert.ToHexStringLower(SHA256.HashData(certificate.RawData));

    private X509Certificate2 Certificate(string key) => key switch
    {
        "RSA" => _pki.Rsa,
        "RSA4096" => _pki.Rsa4096,
        "P256" => _pki.EcP256,
        "P384" => _pki.EcP384,
        _ => throw new ArgumentOutOfRangeException(nameof(key))
    };
}
