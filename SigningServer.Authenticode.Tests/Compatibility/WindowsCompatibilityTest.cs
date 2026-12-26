using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using FluentAssertions.Execution;
using Microsoft.Extensions.Logging.Abstractions;
using NUnit.Framework;
using SigningServer.Core;
using SigningServer.Testing.Windows;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// Signs the same files with Windows and with SigningServer, and lets each of them check the signatures of the other.
/// </summary>
[Platform("Win")]
[SupportedOSPlatform("windows")]
public class WindowsCompatibilityTest
{
    private const int SharingViolation = unchecked((int)0x80070020);
    private const int MaxAttempts = 10;

    private static readonly string[] Extensions = ["exe", "cat", "cab", "msi", "ps1", "msix", "msixbundle", "emsix", "emsixbundle"];

    private readonly Dictionary<string, string> _baseline = [];
    private readonly List<X509Certificate2> _addedIssuers = [];
    private string _directory = null!;
    private Lazy<Dictionary<string, string>> _windowsManifests = null!;

    [OneTimeSetUp]
    public void Prepare()
    {
        _directory = Directory.CreateTempSubdirectory("compatibility").FullName;

        _windowsManifests = new Lazy<Dictionary<string, string>>(() =>
            WindowsManifestSigner.Sign(ManifestCase.All, Directory.CreateDirectory(Path.Combine(_directory, "manifests")).FullName, CompatibilityServer.Address));

        // Windows takes the issuers for the signature from its stores. Certificates in this store are not trusted.
        using var store = new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser, OpenFlags.ReadWrite);
        foreach (var issuer in CompatibilityCertificate.Issuers.Where(i => !store.Certificates.Contains(i)))
        {
            store.Add(issuer);
            _addedIssuers.Add(issuer);
        }
    }

    [OneTimeTearDown]
    public void CleanUp()
    {
        using var store = new X509Store(StoreName.CertificateAuthority, StoreLocation.CurrentUser, OpenFlags.ReadWrite);
        _addedIssuers.ForEach(store.Remove);
        if (WindowsBaseline.UpdatePath != null)
        {
            WindowsBaseline.Update(_baseline);
        }

        try
        {
            Directory.Delete(_directory, true);
        }
        catch (IOException)
        {
            // Virus scanners can still use the files.
        }
    }

    [TestCaseSource(typeof(SigningCases), nameof(SigningCases.AsTestCases))]
    public void ResultIsTheOneOfWindows(object testCase)
    {
        var signingCase = (SigningCase)testCase;
        var (windows, error) = SignWithWindows(signingCase);
        var managed = ManagedSigner.Sign(signingCase, CompatibilityServer.Address);
        var fingerprint = windows == null ? null : Fingerprint.Create(signingCase.Extension, windows);
        _baseline[signingCase.Name] = WindowsBaseline.ToStored(fingerprint);
        TestContext.Out.WriteLine(error ?? "Windows signs the file");

        using (new AssertionScope())
        {
            if (managed != null)
            {
                var file = Write(signingCase.Extension, managed);
                WindowsTrust.HasValidSignature(file).Should().BeTrue("Windows has to accept the signature, but returns 0x{0:X8}", WindowsTrust.Verify(file));
            }

            switch (signingCase.Deviation)
            {
                case Deviation.None when windows == null:
                    managed.Should().BeNull("Windows refuses the file as well: {0}", error);
                    break;
                case Deviation.None:
                    managed.Should().NotBeNull("Windows signs the file");
                    if (managed != null && Fingerprint.Create(signingCase.Extension, managed) is var actual && actual != fingerprint)
                    {
                        KeepDifferentFiles(signingCase, windows!, managed);
                        actual.Should().Be(fingerprint);
                    }

                    ManagedSigner.IsSigned(signingCase.Extension, windows!).Should().BeTrue("SigningServer has to recognize the signature of Windows");
                    break;
                case Deviation.ManagedRefuses:
                    managed.Should().BeNull(signingCase.Reason);
                    windows.Should().NotBeNull("this is a known difference to Windows");
                    break;
                case Deviation.WindowsRefuses:
                    managed.Should().NotBeNull(signingCase.Reason);
                    windows.Should().BeNull("this is a known difference to Windows");
                    break;
                default:
                    managed.Should().NotBeNull();
                    windows.Should().NotBeNull();
                    break;
            }

            if (WindowsBaseline.UpdatePath == null)
            {
                _baseline[signingCase.Name].Should().Be(WindowsBaseline.Get(signingCase.Name), "the recorded result has to be the one of this version of Windows, {0}", Environment.OSVersion);
            }
        }
    }

    [Test]
    public void ManifestIsTheOneOfWindows([ValueSource(typeof(ManifestCase), nameof(ManifestCase.All))] object manifestCase)
    {
        var manifest = (ManifestCase)manifestCase;
        var windows = ManifestCase.Normalize(_windowsManifests.Value[manifest.Name]);
        _baseline[manifest.BaselineName] = WindowsBaseline.ToStored(windows);

        ManifestCase.Normalize(manifest.Sign(CompatibilityServer.Address)).Should().Be(windows);
        if (WindowsBaseline.UpdatePath == null)
        {
            _baseline[manifest.BaselineName].Should().Be(WindowsBaseline.Get(manifest.BaselineName), "the recorded result has to be the one of this version of Windows");
        }
    }

    [Test]
    public void ChangesAreFoundAsByWindows([ValueSource(typeof(ChangedFiles), nameof(ChangedFiles.All))] object changedFiles)
    {
        var files = (ChangedFiles)changedFiles;

        var windows = files.Check(content => WindowsTrust.HasValidSignature(Write(files.Extension, content)));
        _baseline[files.BaselineName] = windows;

        files.ShouldMatchWindows(files.Check(content => ManagedSigner.IsSigned(files.Extension, content)), windows);
        if (WindowsBaseline.UpdatePath == null)
        {
            windows.Should().Be(WindowsBaseline.Get(files.BaselineName), "the recorded result has to be the one of this version of Windows, {0}", Environment.OSVersion);
        }
    }

    [Test]
    public void SignaturesOfTheOtherAreReplaced([ValueSource(nameof(Extensions))] string extension)
    {
        var unsigned = new SigningCase("", extension, SigningCases.GetRepresentative(extension, HashAlgorithmName.SHA256)!);
        var other = unsigned with { Certificate = CompatibilityCertificate.EcP256 };
        var expected = Fingerprint.Create(extension, ManagedSigner.Sign(unsigned, null)!);

        var signedByWindows = SignWithWindows(other).File!;
        var signedByManaged = ManagedSigner.Sign(other, null)!;

        Fingerprint.Create(extension, ManagedSigner.Sign(unsigned with { Create = () => signedByWindows }, null)!).Should().Be(expected);
        Fingerprint.Create(extension, SignWithWindows(unsigned with { Create = () => signedByManaged }).File!).Should().Be(expected);
    }

    [Test]
    public void RemovingTheSignatureOfAnImageHasTheResultOfWindows([Values(0, 3, 8)] int overlay)
    {
        var signingCase = new SigningCase("", "exe", new TestImage { Overlay = overlay }.ToArray);
        var file = Write(signingCase.Extension, ManagedSigner.Sign(signingCase, null)!);
        using var managed = new MemoryStream();
        managed.Write(File.ReadAllBytes(file));

        WindowsSigner.RemoveImageSignature(file);
        ManagedSigner.GetFormat("exe").RemoveSignature(managed);

        managed.ToArray().Should().Equal(File.ReadAllBytes(file));
    }

    [Test]
    public void FilesWithoutSignatureAreNotSignedForWindows([ValueSource(nameof(Extensions))] string extension)
    {
        var signingCase = new SigningCase("", extension, SigningCases.GetRepresentative(extension, HashAlgorithmName.SHA256)!);
        using var file = new MemoryStream();
        file.Write(ManagedSigner.Sign(signingCase, null));

        ManagedSigner.GetFormat(extension).RemoveSignature(file);

        WindowsTrust.HasValidSignature(Write(signingCase.Extension, file.ToArray())).Should().BeFalse();
    }

    /// <summary>
    /// The complete tool with the certificates of the system and the usual timestamp requests.
    /// </summary>
    [Test]
    public async Task ToolFindsTheSameIssuersAsWindows([ValueSource(nameof(Extensions))] string extension, [Values] bool hasTimestamp)
    {
        var signingCase = new SigningCase("", extension, SigningCases.GetRepresentative(extension, HashAlgorithmName.SHA256)!) { HasTimestamp = hasTimestamp };
        var file = Write(signingCase.Extension, signingCase.Create());
        var (certificate, privateKey) = (signingCase.Certificate.Certificate, signingCase.Certificate.PrivateKey);

        var response = await new AuthenticodeSigningTool(NullLogger<AuthenticodeSigningTool>.Instance).SignFileAsync(new SignFileRequest(file,
            new Lazy<ValueTask<X509Certificate2>>(ValueTask.FromResult(certificate)), new Lazy<ValueTask<AsymmetricAlgorithm>>(ValueTask.FromResult(privateKey)),
            "", hasTimestamp ? CompatibilityServer.Address : "", null, false), default);

        response.Status.Should().Be(SignFileResponseStatus.FileSigned, response.ErrorMessage);
        WindowsTrust.HasValidSignature(file).Should().BeTrue();
        if (!hasTimestamp)
        {
            Fingerprint.Create(extension, await File.ReadAllBytesAsync(file)).Should().Be(Fingerprint.Create(extension, SignWithWindows(signingCase).File!));
        }
    }

    private (byte[]? File, string? Error) SignWithWindows(SigningCase signingCase)
    {
        for (var attempt = 1;; attempt++)
        {
            var file = Write(signingCase.Extension, signingCase.Create());
            try
            {
                WindowsSigner.Sign(file, signingCase.Certificate.Certificate, signingCase.Certificate.PrivateKey, signingCase.HashAlgorithm, signingCase.HasTimestamp ? CompatibilityServer.Address : null);
                return (File.ReadAllBytes(file), null);
            }
            catch (Win32Exception e) when (e.NativeErrorCode == SharingViolation && attempt < MaxAttempts)
            {
                Thread.Sleep(attempt * 50); // virus scanners open files directly after they were written
            }
            catch (Win32Exception e)
            {
                return (null, e.Message);
            }
        }
    }

    private string Write(string extension, byte[] content)
    {
        var file = Path.Combine(_directory, $"{Guid.NewGuid():N}.{extension}");
        File.WriteAllBytes(file, content);
        return file;
    }

    /// <summary>
    /// The build uploads these files if a test fails.
    /// </summary>
    private static void KeepDifferentFiles(SigningCase signingCase, byte[] windows, byte[] managed)
    {
        var directory = Directory.CreateDirectory(Path.Combine(TestContext.CurrentContext.WorkDirectory, "Differences")).FullName;
        File.WriteAllBytes(Path.Combine(directory, $"{signingCase.Name}.windows.{signingCase.Extension}"), windows);
        File.WriteAllBytes(Path.Combine(directory, $"{signingCase.Name}.managed.{signingCase.Extension}"), managed);
    }
}
