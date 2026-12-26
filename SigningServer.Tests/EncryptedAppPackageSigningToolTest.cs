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

[TestFixture("emsix")]
[TestFixture("emsixbundle")]
public class EncryptedAppPackageSigningToolTest(string extension) : UnitTestBase
{
    private readonly AuthenticodeSigningTool _signingTool = new(AssemblyEvents.LoggerProvider.CreateLogger<AuthenticodeSigningTool>());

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

    [Test]
    public async Task IsFileSigned_ReturnsWhetherTheFileIsSigned()
    {
        (await _signingTool.IsFileSignedAsync(GetFile("TestFiles", "signed"), CancellationToken.None)).Should().BeTrue();
        (await _signingTool.IsFileSignedAsync(GetFile("TestFiles", "unsigned"), CancellationToken.None)).Should().BeFalse();
    }

    [Test]
    [DeploymentItem("TestFiles", "Encrypted_SignFile_Works")]
    public async Task SignFile_Unsigned_Works()
    {
        await CanSignAsync(_signingTool, GetFile("Encrypted_SignFile_Works", "unsigned"));
    }

    [Test]
    [DeploymentItem("TestFiles", "Encrypted_NoResign_Fails")]
    public async Task SignFile_Signed_NoResign_Fails()
    {
        await CannotResignAsync(_signingTool, GetFile("Encrypted_NoResign_Fails", "signed"));
    }

    [Test]
    [DeploymentItem("TestFiles", "Encrypted_Resign_Works")]
    public async Task SignFile_Signed_Resign_Works()
    {
        await CanResignAsync(_signingTool, GetFile("Encrypted_Resign_Works", "signed"));
    }

    private string GetFile(string folder, string kind) => Path.Combine(ExecutionDirectory, folder, kind, $"{char.ToUpperInvariant(kind[0])}{kind[1..]}.{extension}");
}
