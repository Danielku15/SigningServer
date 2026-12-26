using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.Extensions.Logging;
using NUnit.Framework;
using SigningServer.Core;
using SigningServer.Authenticode;

namespace SigningServer.Test;


public class AppxSigningToolTest : UnitTestBase
{
    [Test]
    public async Task IsFileSigned_UnsignedFile_ReturnsFalse()
    {
        var signingTool = CreateSignTool();
        File.Exists("TestFiles/unsigned/Unsigned.appx").Should().BeTrue();
        (await signingTool.IsFileSignedAsync("TestFiles/unsigned/Unsigned.appx", CancellationToken.None)).Should()
            .BeFalse();
    }

    private static AuthenticodeSigningTool CreateSignTool()
    {
        return new AuthenticodeSigningTool(AssemblyEvents.LoggerProvider.CreateLogger<AuthenticodeSigningTool>());
    }

    [Test]
    public async Task IsFileSigned_SignedFile_ReturnsTrue()
    {
        var signingTool = CreateSignTool();
        File.Exists("TestFiles/signed/Signed.appx").Should().BeTrue();
        (await signingTool.IsFileSignedAsync("TestFiles/signed/Signed.appx", CancellationToken.None)).Should().BeTrue();
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, "SignFile_Works/unsigned/Unsigned.appx");
    }

    [Test]
    [DeploymentItem("TestFiles", "Unsigned_WrongPublishedFails")]
    public async Task SignFile_Unsigned_WrongPublishedFails()
    {
        var signingTool = CreateSignTool();
        var fileName = "Unsigned_WrongPublishedFails/error/UnsignedWrongPublisher.appx";
        signingTool.IsFileSupported(fileName).Should().BeTrue();
        var request = new SignFileRequest(
            fileName,
            AssemblyEvents.Certificate,
            AssemblyEvents.PrivateKey,
            string.Empty,
            TimestampServer,
            null,
            true
        );
        var response = await signingTool.SignFileAsync(request, CancellationToken.None);
        Trace.WriteLine(response);
        response.Status.Should().Be(SignFileResponseStatus.FileNotSignedError);
        (await signingTool.IsFileSignedAsync(fileName, CancellationToken.None)).Should().BeFalse();
        response.ResultFiles.Should().BeNull();
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, "NoResign_Fails/signed/Signed.appx");
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Works")]
    public async Task SignFile_Signed_Resign_Works()
    {
        var signingTool = CreateSignTool();
        var fileName = "NoResign_Works/signed/Signed.appx";
        signingTool.IsFileSupported(fileName).Should().BeTrue();
        var request = new SignFileRequest(
            fileName,
            AssemblyEvents.Certificate,
            AssemblyEvents.PrivateKey,
            string.Empty,
            TimestampServer,
            null,
            true
        );
        var response = await signingTool.SignFileAsync(request, CancellationToken.None);
        response.Status.Should().Be(SignFileResponseStatus.FileResigned);
        (await signingTool.IsFileSignedAsync(fileName, CancellationToken.None)).Should().BeTrue();
        response.ResultFiles!.Count.Should().Be(1);
    }
}
