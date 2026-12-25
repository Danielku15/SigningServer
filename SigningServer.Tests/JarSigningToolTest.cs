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

public class JarSigningToolTest : UnitTestBase
{
    #region Jar

    [Test]
    public async Task IsFileSigned_UnsignedFile_Jar_ReturnsFalse()
    {
        var signingTool = new JarSigningTool();
        File.Exists("TestFiles/unsigned/unsigned.jar").Should().BeTrue();
        (await signingTool.IsFileSignedAsync("TestFiles/unsigned/unsigned.jar", CancellationToken.None)).Should()
            .BeFalse();
    }

    [Test]
    public async Task IsFileSigned_SignedFile_Jar_ReturnsTrue()
    {
        var signingTool = new JarSigningTool();
        File.Exists("TestFiles/signed/signed.jar").Should().BeTrue();
        (await signingTool.IsFileSignedAsync("TestFiles/signed/signed.jar", CancellationToken.None)).Should().BeTrue();
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Jar_Works()
    {
        await CanSignAsync(new JarSigningTool(), "SignFile_Works/unsigned/unsigned.jar");
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Jar_NoResign_Fails()
    {
        await CannotResignAsync(new JarSigningTool(), "NoResign_Fails/signed/signed.jar");
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Jar_Resign_Works()
    {
        await CanResignAsync(new JarSigningTool(), "Resign_Works/signed/signed.jar");
    }

    [TestCase("unsigned.jar", "SHA1", "SHA1-Digest")]
    [TestCase("unsigned.jar", "SHA256", "SHA-256-Digest")]
    [TestCase("unsigned.jar", "SHA384", "SHA-384-Digest")]
    [TestCase("unsigned.jar", "SHA512", "SHA-512-Digest")]
    [TestCase("unsigned.jar", "Invalid", "SHA-256-Digest")]
    [TestCase("unsigned.jar", null, "SHA-256-Digest")]
    [TestCase("unsigned.jar", "", "SHA-256-Digest")]
    [TestCase("unsigned.aab", "SHA1", "SHA1-Digest")]
    [TestCase("unsigned.aab", "SHA256", "SHA-256-Digest")]
    [TestCase("unsigned.aab", "SHA384", "SHA-384-Digest")]
    [TestCase("unsigned.aab", "SHA512", "SHA-512-Digest")]
    [TestCase("unsigned.aab", "Invalid", "SHA-256-Digest")]
    [TestCase("unsigned.aab", null, "SHA-256-Digest")]
    [TestCase("unsigned.aab", "", "SHA-256-Digest")]
    [DeploymentItem("TestFiles", "Jar_HashAlgorithm")]
    public async Task SignFile_RespectsHashAlgorithm(string inputFile, string? hashAlgorithm, string expectedDigest)
    {
        var request = new SignFileRequest(
            $"Jar_HashAlgorithm/unsigned/{inputFile}",
            AssemblyEvents.Certificate,
            AssemblyEvents.PrivateKey,
            string.Empty,
            TimestampServer,
            hashAlgorithm,
            false
        );
        var response = await new JarSigningTool().SignFileAsync(request, CancellationToken.None);

        response.Status.Should().Be(SignFileResponseStatus.FileSigned);
        AssertManifestDigest(response.ResultFiles!.Single().OutputFilePath, expectedDigest);
    }

    #endregion

    #region Aab

    [Test]
    public async Task IsFileSigned_UnsignedFile_Aab_ReturnsFalse()
    {
        var signingTool = new JarSigningTool();
        File.Exists("TestFiles/unsigned/unsigned.aab").Should().BeTrue();
        (await signingTool.IsFileSignedAsync("TestFiles/unsigned/unsigned.aab", CancellationToken.None)).Should()
            .BeFalse();
    }

    [Test]
    public async Task IsFileSigned_SignedFile_Aab_ReturnsTrue()
    {
        var signingTool = new JarSigningTool();
        File.Exists("TestFiles/signed/signed.aab").Should().BeTrue();
        (await signingTool.IsFileSignedAsync("TestFiles/signed/signed.aab", CancellationToken.None)).Should().BeTrue();
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Aab_Works()
    {
        await CanSignAsync(new JarSigningTool(), "SignFile_Works/unsigned/unsigned.aab");
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Aab_NoResign_Fails()
    {
        await CannotResignAsync(new JarSigningTool(), "NoResign_Fails/signed/signed.aab");
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Aab_Resign_Works()
    {
        await CanResignAsync(new JarSigningTool(), "Resign_Works/signed/signed.aab");
    }

    #endregion
}
