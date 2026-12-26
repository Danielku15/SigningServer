using System.IO;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.Extensions.Logging;
using NUnit.Framework;
using SigningServer.Authenticode;

namespace SigningServer.Test;


public class PowerShellSigningToolTest : UnitTestBase
{
    [Test]
    public async Task IsFileSigned_UnsignedFile_ReturnsFalse()
    {
        var signingTool = CreateSignTool();
        File.Exists("TestFiles/unsigned/Unsigned.ps1").Should().BeTrue();
        (await signingTool.IsFileSignedAsync("TestFiles/unsigned/Unsigned.ps1", CancellationToken.None)).Should().BeFalse();
    }

    private static AuthenticodeSigningTool CreateSignTool()
    {
        return new AuthenticodeSigningTool(AssemblyEvents.LoggerProvider.CreateLogger<AuthenticodeSigningTool>());
    }

    [Test]
    public async Task IsFileSigned_SignedFile_ReturnsTrue()
    {
        var signingTool = CreateSignTool();
        File.Exists("TestFiles/signed/Signed.ps1").Should().BeTrue();
        (await signingTool.IsFileSignedAsync("TestFiles/signed/Signed.ps1", CancellationToken.None)).Should().BeTrue();
    }

    [Test]
    [DeploymentItem("TestFiles", "Unsign_Works")]
    public async Task Unsign_Works()
    {
        var signingTool = CreateSignTool();
        {
            (await signingTool.IsFileSignedAsync("Unsign_Works/signed/Signed.ps1", CancellationToken.None)).Should().BeTrue();
            signingTool.UnsignFile("Unsign_Works/signed/Signed.ps1");
            (await signingTool.IsFileSignedAsync("Unsign_Works/signed/Signed.ps1", CancellationToken.None)).Should().BeFalse();
        }
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, "SignFile_Works/unsigned/Unsigned.ps1");
    }


    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, "NoResign_Fails/signed/Signed.ps1");
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, "Resign_Works/signed/Signed.ps1");
    }
}
