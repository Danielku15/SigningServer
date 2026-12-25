using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Android;
using SigningServer.Core;

namespace SigningServer.Test;

public class AndroidApkSigningToolTest : UnitTestBase
{
    [Test]
    public async Task IsFileSigned_UnsignedFile_ReturnsFalse()
    {
        var signingTool = new AndroidApkSigningTool();
        File.Exists("TestFiles/unsigned/unsigned-aligned.apk").Should().BeTrue();
        (await signingTool.IsFileSignedAsync("TestFiles/unsigned/unsigned-aligned.apk", CancellationToken.None))
            .Should().BeFalse();
    }

    [Test]
    public async Task IsFileSigned_SignedFile_ReturnsTrue()
    {
        var signingTool = new AndroidApkSigningTool();
        File.Exists("TestFiles/signed/signed-aligned.apk").Should().BeTrue();
        (await signingTool.IsFileSignedAsync("TestFiles/signed/signed-aligned.apk", CancellationToken.None)).Should()
            .BeTrue();
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_ApkAligned_Works()
    {
        await CanSignAsync(new AndroidApkSigningTool(), "SignFile_Works/unsigned/unsigned-aligned.apk");
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_ApkUnaligned_Works()
    {
        await CanSignAsync(new AndroidApkSigningTool(), "SignFile_Works/unsigned/unsigned-unaligned.apk");
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_ApkUnaligned_NoResign_Fails()
    {
        await CannotResignAsync(new AndroidApkSigningTool(), "NoResign_Fails/signed/signed-unaligned.apk");
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_ApkAligned_NoResign_Fails()
    {
        await CannotResignAsync(new AndroidApkSigningTool(), "NoResign_Fails/signed/signed-aligned.apk");
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_ApkAligned_Resign_Works()
    {
        await CanResignAsync(new AndroidApkSigningTool(), "Resign_Works/signed/signed-aligned.apk");
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_ApkUnaligned_Resign_Works()
    {
        await CannotResignAsync(new AndroidApkSigningTool(), "Resign_Works/signed/signed-unaligned.apk");
    }

    [TestCase("unsigned-unaligned.apk", "SHA-1", "SHA1-Digest")]
    [TestCase("unsigned-unaligned.apk", "SHA-256", "SHA1-Digest")]
    [TestCase("unsigned-unaligned.apk", "Automatic", "SHA1-Digest")]
    [TestCase("unsigned-unaligned.apk", "Invalid", "SHA1-Digest")]
    [TestCase("unsigned-unaligned.apk", null, "SHA1-Digest")]
    [TestCase("unsigned-unaligned-minsdk-24.apk", "SHA-1", "SHA-256-Digest")]
    [TestCase("unsigned-unaligned-minsdk-24.apk", "SHA-256", "SHA-256-Digest")]
    [TestCase("unsigned-unaligned-minsdk-24.apk", "Automatic", "SHA-256-Digest")]
    [TestCase("unsigned-unaligned-minsdk-24.apk", "Invalid", "SHA-256-Digest")]
    [TestCase("unsigned-unaligned-minsdk-24.apk", null, "SHA-256-Digest")]
    [DeploymentItem("TestFiles", "ApkIgnores")]
    public async Task SignFile_Ignores_HashAlgorithm(string inputFile, string? hashAlgorithm, string expectedDigest)
    {
        var request = new SignFileRequest(
            $"ApkIgnores/unsigned/{inputFile}",
            AssemblyEvents.Certificate,
            AssemblyEvents.PrivateKey,
            string.Empty,
            TimestampServer,
            hashAlgorithm,
            false
        );
        var response = await new AndroidApkSigningTool().SignFileAsync(request, CancellationToken.None);

        response.Status.Should().Be(SignFileResponseStatus.FileSigned);
        response.ResultFiles.Should().HaveCount(2);
        AssertManifestDigest(response.ResultFiles![0].OutputFilePath, expectedDigest);
    }
}
