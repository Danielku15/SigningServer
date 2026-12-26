using System;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Core;

namespace SigningServer.Test;

public class UnitTestBase
{
    internal static readonly string ExecutionDirectory = AppDomain.CurrentDomain.BaseDirectory;
    protected static string TimestampServer => AssemblyEvents.TimestampServer.Address;

    /// <summary>
    /// The timestamp server for tests which sign files directly with a signing tool. Empty for signatures without timestamp.
    /// </summary>
    protected virtual string ToolTimestampServer => TimestampServer;

    protected static string Sha1TimestampServer => AssemblyEvents.TimestampServer.Address;

    protected async Task CanSignAsync(ISigningTool signingTool, string fileName, string? hashAlgorithm = null)
    {
        signingTool.IsFileSupported(fileName).Should().BeTrue();
        RequireSignaturesWith(hashAlgorithm);

        var timestampServer = "SHA1".Equals(hashAlgorithm, StringComparison.OrdinalIgnoreCase)
            ? Sha1TimestampServer
            : ToolTimestampServer;

        var request = new SignFileRequest(
            fileName,
            AssemblyEvents.Certificate,
            AssemblyEvents.PrivateKey,
            string.Empty,
            timestampServer,
            hashAlgorithm,
            false
        );
        var response = await signingTool.SignFileAsync(request, CancellationToken.None);

        response.Status.Should().Be(SignFileResponseStatus.FileSigned);
        (await signingTool.IsFileSignedAsync(response.ResultFiles![0].OutputFilePath, CancellationToken.None)).Should()
            .BeTrue();
        await CustomFileSignVerificationAsync(response.ResultFiles[0].OutputFilePath);
        response.ResultFiles.Should().NotBeNull();
        response.ResultFiles.Count.Should().BeGreaterThan(0);
    }

    /// <summary>
    /// Ignores the current test if the crypto policy of the system forbids signatures with the algorithm. Some Linux distributions do not allow SHA-1.
    /// </summary>
    protected static void RequireSignaturesWith(string? hashAlgorithm)
    {
        using var key = RSA.Create(2048);
        try
        {
            key.SignData([], new HashAlgorithmName(hashAlgorithm ?? "SHA256"), RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            Assert.Ignore($"{hashAlgorithm} signatures are disabled by the crypto policy of this system");
        }
    }

    protected virtual ValueTask CustomFileSignVerificationAsync(string outputFilePath)
    {
        return ValueTask.CompletedTask;
    }


    protected const string Sha1Oid = "1.3.14.3.2.26";

    protected void EnsureSignature(string fileName, string hashAlgorithmOid)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var signerInfo = CertificateHelper.GetDigitalCertificate(fileName);
        signerInfo.Should().NotBeNull();
        signerInfo.SignerInfos.Count.Should().Be(1);

        signerInfo.SignerInfos[0].DigestAlgorithm.Value.Should().Be(hashAlgorithmOid);
    }

    protected async Task CanResignAsync(ISigningTool signingTool, string fileName)
    {
        signingTool.IsFileSupported(fileName).Should().BeTrue();

        var request = new SignFileRequest(
            fileName,
            AssemblyEvents.Certificate,
            AssemblyEvents.PrivateKey,
            string.Empty,
            ToolTimestampServer,
            null,
            true
        );
        var response = await signingTool.SignFileAsync(request, CancellationToken.None);

        response.Status.Should().Be(SignFileResponseStatus.FileResigned);
        (await signingTool.IsFileSignedAsync(fileName, CancellationToken.None)).Should().BeTrue();
        await CustomFileSignVerificationAsync(fileName);
        response.ResultFiles.Should().NotBeNull();
        response.ResultFiles!.Count.Should().BeGreaterThan(0);
    }

    protected async Task CannotResignAsync(ISigningTool signingTool, string fileName)
    {
        signingTool.IsFileSupported(fileName).Should().BeTrue();

        var request = new SignFileRequest(
            fileName,
            AssemblyEvents.Certificate,
            AssemblyEvents.PrivateKey,
            string.Empty,
            ToolTimestampServer,
            null, 
            false
        );
        var response = await signingTool.SignFileAsync(request, CancellationToken.None);

        Trace.WriteLine(response);
        response.Status.Should().Be(SignFileResponseStatus.FileAlreadySigned);
        (await signingTool.IsFileSignedAsync(fileName, CancellationToken.None)).Should().BeTrue();
        await CustomFileSignVerificationAsync(fileName);
        response.ResultFiles.Should().BeNull();
    }
}
