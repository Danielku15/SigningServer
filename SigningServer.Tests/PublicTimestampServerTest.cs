using System.IO;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.Extensions.Logging;
using NUnit.Framework;
using SigningServer.Authenticode;
using SigningServer.ClickOnce;
using SigningServer.Core;
using SigningServer.NuGet;

namespace SigningServer.Test;

/// <summary>
/// Signs files with timestamps of public servers. These tests need the internet and are only run on request: --filter "TestCategory=PublicTimestampServer"
/// </summary>
[Explicit]
[Category("PublicTimestampServer")]
public class PublicTimestampServerTest : UnitTestBase
{
    private const string GlobalSign = "http://timestamp.globalsign.com/tsa/r6advanced1";
    private const string Sectigo = "http://timestamp.sectigo.com";
    private const string DigiCert = "http://timestamp.digicert.com";

    [TestCase("Unsigned.exe", "SHA256", GlobalSign)]
    [TestCase("Unsigned.exe", "SHA256", Sectigo)]
    [TestCase("Unsigned.exe", "SHA512", DigiCert)]
    [TestCase("Unsigned.exe", "SHA1", Sectigo)]
    [TestCase("Unsigned.application", null, GlobalSign)]
    [TestCase("Unsigned.nupkg", "SHA256", GlobalSign)]
    public async Task SignFile_Works(string fileName, string? hashAlgorithm, string timestampServer)
    {
        RequireSignaturesWith(hashAlgorithm);
        ISigningTool tool = Path.GetExtension(fileName) switch
        {
            ".application" => new ClickOnceSigningTool(AssemblyEvents.LoggerProvider.CreateLogger<ClickOnceSigningTool>()),
            ".nupkg" => new NuGetSigningTool(AssemblyEvents.LoggerProvider.CreateLogger<NuGetSigningTool>()),
            _ => new AuthenticodeSigningTool(AssemblyEvents.LoggerProvider.CreateLogger<AuthenticodeSigningTool>())
        };
        var file = Path.Combine(Directory.CreateDirectory(Path.Combine(ExecutionDirectory, "PublicTimestampServer")).FullName, fileName);
        File.Copy(Path.Combine(ExecutionDirectory, "TestFiles", "unsigned", fileName), file, overwrite: true);

        var response = await tool.SignFileAsync(new SignFileRequest(file, AssemblyEvents.Certificate, AssemblyEvents.PrivateKey, "", timestampServer, hashAlgorithm, true), CancellationToken.None);

        response.Status.Should().Be(SignFileResponseStatus.FileSigned, response.ErrorMessage);
        (await tool.IsFileSignedAsync(response.ResultFiles![0].OutputFilePath, CancellationToken.None)).Should().BeTrue();
    }
}
