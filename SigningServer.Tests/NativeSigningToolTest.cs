using System.IO;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.Extensions.Logging;
using NUnit.Framework;
using SigningServer.MsSign;

namespace SigningServer.Test;

public class NativeSigningToolTest : UnitTestBase
{
    private static NativeSigningTool CreateSignTool()
    {
        return new NativeSigningTool(AssemblyEvents.LoggerProvider.CreateLogger<NativeSigningTool>());
    }

    #region Signing Works

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Cab_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works/unsigned/unsigned.cab"));
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Msi_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works/unsigned/unsigned.msi"));
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Cat_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works/unsigned/unsigned.cat"));
    }

    #endregion

    #region Signing Works (Sha1)

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works_Sha1")]
    public async Task SignFile_Unsigned_Cab_Works_Sha1()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/unsigned.cab"), "SHA1");
        EnsureSignature(Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/unsigned.cab"), Sha1Oid);
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works_Sha1")]
    public async Task SignFile_Unsigned_Msi_Works_Sha1()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/unsigned.msi"), "SHA1");
        EnsureSignature(Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/unsigned.msi"), Sha1Oid);
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works_Sha1")]
    public async Task SignFile_Unsigned_Cat_Works_Sha1()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/unsigned.cat"), "SHA1");
        EnsureSignature(Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/unsigned.cat"), Sha1Oid);
    }

    #endregion

    #region Resign Fails

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Cab_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, Path.Combine(ExecutionDirectory, "NoResign_Fails/signed/signed.cab"));
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Msi_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, Path.Combine(ExecutionDirectory, "NoResign_Fails/signed/signed.msi"));
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Cat_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, Path.Combine(ExecutionDirectory, "NoResign_Fails/signed/signed.cat"));
    }

    #endregion

    #region Resign Works

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Cab_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, Path.Combine(ExecutionDirectory, "Resign_Works/signed/signed.cab"));
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Msi_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, Path.Combine(ExecutionDirectory, "Resign_Works/signed/signed.msi"));
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Cat_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, Path.Combine(ExecutionDirectory, "Resign_Works/signed/signed.cat"));
    }

    #endregion
}
