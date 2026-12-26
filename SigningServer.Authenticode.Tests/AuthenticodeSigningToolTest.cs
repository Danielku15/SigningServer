using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using NUnit.Framework;
using SigningServer.Core;

namespace SigningServer.Authenticode.Tests;

public class AuthenticodeSigningToolTest
{
    private static readonly string[] Extensions = ["exe", "dll", "sys", "arx", "cat", "cab", "msi"];

    private readonly AuthenticodeSigningTool _tool = new(NullLogger<AuthenticodeSigningTool>.Instance);
    private string _directory = null!;

    [SetUp]
    public void CreateDirectory() => _directory = Directory.CreateTempSubdirectory("authenticode").FullName;

    [TearDown]
    public void DeleteDirectory() => Directory.Delete(_directory, true);

    [Test]
    public async Task SignsUnsignedFiles([ValueSource(nameof(Extensions))] string extension, [Values(null, "SHA1", "sha384", "SHA512")] string? hashAlgorithm)
    {
        TestCertificates.RequireSignaturesWith(new HashAlgorithmName(hashAlgorithm?.ToUpperInvariant() ?? "SHA256"));
        var file = CopyTestFile("unsigned", extension);
        (await _tool.IsFileSignedAsync(file, default)).Should().BeFalse();

        var response = await SignAsync(file, hashAlgorithm);

        response.Status.Should().Be(SignFileResponseStatus.FileSigned);
        response.ResultFiles.Should().Equal(new SignFileResponseFileInfo("original.name", file));
        (await _tool.IsFileSignedAsync(file, default)).Should().BeTrue();
    }

    [Test]
    public async Task SignedFilesAreOnlySignedAgainOnRequest([ValueSource(nameof(Extensions))] string extension)
    {
        var file = CopyTestFile("signed", extension);
        var before = await File.ReadAllBytesAsync(file);

        (await SignAsync(file)).Status.Should().Be(SignFileResponseStatus.FileAlreadySigned);
        (await File.ReadAllBytesAsync(file)).Should().Equal(before);

        (await SignAsync(file, overwrite: true)).Status.Should().Be(SignFileResponseStatus.FileResigned);
        (await File.ReadAllBytesAsync(file)).Should().NotEqual(before);
        (await _tool.IsFileSignedAsync(file, default)).Should().BeTrue();
    }

    [Test]
    public async Task UnsignRemovesTheSignature([ValueSource(nameof(Extensions))] string extension)
    {
        var file = CopyTestFile("signed", extension);

        _tool.UnsignFile(file);

        (await _tool.IsFileSignedAsync(file, default)).Should().BeFalse();
    }

    [Test]
    public async Task DamagedFilesAreReportedAsError()
    {
        var file = Path.Combine(_directory, "damaged.exe");
        await File.WriteAllTextAsync(file, "This is no executable");
        (await _tool.IsFileSignedAsync(file, default)).Should().BeFalse();

        var response = await SignAsync(file);

        response.Status.Should().Be(SignFileResponseStatus.FileNotSignedError);
        response.ErrorMessage.Should().NotBeEmpty();
        response.ResultFiles.Should().BeNull();
    }

    /// <summary>
    /// The packages were signed by Windows.
    /// </summary>
    [TestCase("appx")]
    [TestCase("emsix")]
    [TestCase("emsixbundle")]
    public async Task DetectsSignedAppPackages(string extension)
    {
        (await _tool.IsFileSignedAsync(CopyTestFile("signed", extension), default)).Should().BeTrue();
        (await _tool.IsFileSignedAsync(CopyTestFile("unsigned", extension), default)).Should().BeFalse();
    }

    [Test]
    public void SupportsAuthenticodeFormats()
    {
        _tool.IsFileSupported("Setup.EXE").Should().BeTrue();
        _tool.IsFileSupported("Setup.zip").Should().BeFalse();
        _tool.SupportedFileExtensions.Should().BeEquivalentTo(Extensions.Concat(["ps1", "psm1", "appx", "msix", "appxbundle", "msixbundle", "eappx", "emsix", "eappxbundle", "emsixbundle"]).Select(e => "." + e));
        _tool.SupportedHashAlgorithms.Should().Contain(["SHA1", "SHA256", "SHA384", "SHA512"]);
    }

    private ValueTask<SignFileResponse> SignAsync(string file, string? hashAlgorithm = null, bool overwrite = false) =>
        _tool.SignFileAsync(new SignFileRequest(file,
            new Lazy<ValueTask<X509Certificate2>>(ValueTask.FromResult(TestCertificates.Rsa)),
            new Lazy<ValueTask<AsymmetricAlgorithm>>(ValueTask.FromResult(TestCertificates.GetPrivateKey(TestCertificates.Rsa))),
            "original.name", "", hashAlgorithm, overwrite), default);

    private string CopyTestFile(string kind, string extension)
    {
        var source = Directory.EnumerateFiles(Path.Combine(TestContext.CurrentContext.TestDirectory, "TestFiles", kind), "*." + extension).Single();
        var target = Path.Combine(_directory, Path.GetFileName(source));
        File.Copy(source, target);
        return target;
    }
}
