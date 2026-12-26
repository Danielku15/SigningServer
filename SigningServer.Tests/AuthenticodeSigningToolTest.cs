using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.Extensions.Logging;
using NUnit.Framework;
using SigningServer.Authenticode;
using SigningServer.Testing.Windows;

namespace SigningServer.Test;

public class AuthenticodeSigningToolTest : UnitTestBase
{
    [Test]
    public async Task IsFileSigned_Dll_UnsignedFile_ReturnsFalse()
    {
        var signingTool = CreateSignTool();
        File.Exists(Path.Combine(ExecutionDirectory, "TestFiles/unsigned/Unsigned.dll")).Should().BeTrue();
        (await signingTool.IsFileSignedAsync(Path.Combine(ExecutionDirectory, "TestFiles/unsigned/Unsigned.dll"), CancellationToken.None)).Should().BeFalse();
    }

    /// <summary>
    /// Lets Windows check the signature.
    /// </summary>
    protected override ValueTask CustomFileSignVerificationAsync(string outputFilePath)
    {
        if (OperatingSystem.IsWindows())
        {
            WindowsTrust.HasValidSignature(outputFilePath).Should().BeTrue("Windows has to accept the signature");
        }

        return ValueTask.CompletedTask;
    }

    private static AuthenticodeSigningTool CreateSignTool()
    {
        return new AuthenticodeSigningTool(AssemblyEvents.LoggerProvider.CreateLogger<AuthenticodeSigningTool>());
    }

    [Test]
    public async Task IsFileSigned_Dll_SignedFile_ReturnsTrue()
    {
        var signingTool = CreateSignTool();
        File.Exists(Path.Combine(ExecutionDirectory, "TestFiles/signed/Signed.dll")).Should().BeTrue();
        (await signingTool.IsFileSignedAsync(Path.Combine(ExecutionDirectory, "TestFiles/signed/Signed.dll"), CancellationToken.None)).Should().BeTrue();
    }

    [Test]
    [DeploymentItem("TestFiles", "Unsign_Works")]
    public async Task Unsign_Dll_Works()
    {
        var signingTool = CreateSignTool();
        var file = Path.Combine(ExecutionDirectory, "Unsign_Works/signed/Signed.dll");
        (await signingTool.IsFileSignedAsync(file, CancellationToken.None)).Should().BeTrue();
        signingTool.UnsignFile(file);
        (await signingTool.IsFileSignedAsync(file, CancellationToken.None)).Should().BeFalse();
    }

    #region Signing Works

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Exe_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works/unsigned/Unsigned.exe"));
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Dll_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works/unsigned/Unsigned.dll"));
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Sys_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works/unsigned/Unsigned.sys"));
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Arx_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works/unsigned/Unsigned.arx"));
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Cab_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works/unsigned/Unsigned.cab"));
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Cat_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works/unsigned/Unsigned.cat"));
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works")]
    public async Task SignFile_Unsigned_Msi_Works()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works/unsigned/Unsigned.msi"));
    }

    #endregion

    #region Signing Works (Sha1)

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works_Sha1")]
    public async Task SignFile_Unsigned_Exe_Works_Sha1()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.exe"), "SHA1");
        EnsureSignature(Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.exe"), Sha1Oid);
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works_Sha1")]
    public async Task SignFile_Unsigned_Dll_Works_Sha1()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.dll"), "SHA1");
        EnsureSignature(Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.dll"), Sha1Oid);
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works_Sha1")]
    public async Task SignFile_Unsigned_Sys_Works_Sha1()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.sys"), "SHA1");
        EnsureSignature(Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.sys"), Sha1Oid);
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works_Sha1")]
    public async Task SignFile_Unsigned_Arx_Works_Sha1()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.arx"), "SHA1");
        EnsureSignature(Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.arx"), Sha1Oid);
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works_Sha1")]
    public async Task SignFile_Unsigned_Cab_Works_Sha1()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.cab"), "SHA1");
        EnsureSignature(Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.cab"), Sha1Oid);
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works_Sha1")]
    public async Task SignFile_Unsigned_Cat_Works_Sha1()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.cat"), "SHA1");
        EnsureSignature(Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.cat"), Sha1Oid);
    }

    [Test]
    [DeploymentItem("TestFiles", "SignFile_Works_Sha1")]
    public async Task SignFile_Unsigned_Msi_Works_Sha1()
    {
        var signingTool = CreateSignTool();
        await CanSignAsync(signingTool, Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.msi"), "SHA1");
        EnsureSignature(Path.Combine(ExecutionDirectory, "SignFile_Works_Sha1/unsigned/Unsigned.msi"), Sha1Oid);
    }

    #endregion

    #region Resign Fails

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Exe_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, Path.Combine(ExecutionDirectory, "NoResign_Fails/signed/Signed.exe"));
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Dll_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, Path.Combine(ExecutionDirectory, "NoResign_Fails/signed/Signed.dll"));
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Sys_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, Path.Combine(ExecutionDirectory, "NoResign_Fails/signed/Signed.sys"));
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Arx_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, Path.Combine(ExecutionDirectory, "NoResign_Fails/signed/Signed.arx"));
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Cab_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, Path.Combine(ExecutionDirectory, "NoResign_Fails/signed/Signed.cab"));
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Cat_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, Path.Combine(ExecutionDirectory, "NoResign_Fails/signed/Signed.cat"));
    }

    [Test]
    [DeploymentItem("TestFiles", "NoResign_Fails")]
    public async Task SignFile_Signed_Msi_NoResign_Fails()
    {
        var signingTool = CreateSignTool();
        await CannotResignAsync(signingTool, Path.Combine(ExecutionDirectory, "NoResign_Fails/signed/Signed.msi"));
    }

    #endregion

    #region Resign Works

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Exe_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, Path.Combine(ExecutionDirectory, "Resign_Works/signed/Signed.exe"));
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Dll_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, Path.Combine(ExecutionDirectory, "Resign_Works/signed/Signed.dll"));
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Sys_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, Path.Combine(ExecutionDirectory, "Resign_Works/signed/Signed.sys"));
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Arx_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, Path.Combine(ExecutionDirectory, "Resign_Works/signed/Signed.arx"));
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Cab_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, Path.Combine(ExecutionDirectory, "Resign_Works/signed/Signed.cab"));
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Cat_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, Path.Combine(ExecutionDirectory, "Resign_Works/signed/Signed.cat"));
    }

    [Test]
    [DeploymentItem("TestFiles", "Resign_Works")]
    public async Task SignFile_Signed_Msi_Resign_Works()
    {
        var signingTool = CreateSignTool();
        await CanResignAsync(signingTool, Path.Combine(ExecutionDirectory, "Resign_Works/signed/Signed.msi"));
    }

    #endregion
}
