using System.Linq;
using FluentAssertions;
using NUnit.Framework;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// Compares signed files with the recorded results of Windows, on all systems.
/// </summary>
public class BaselineTest
{
    [TestCaseSource(typeof(SigningCases), nameof(SigningCases.AsTestCases))]
    public void ResultIsTheOneOfWindows(object testCase)
    {
        var signingCase = (SigningCase)testCase;
        TestCertificates.RequireSignaturesWith(signingCase.HashAlgorithm);
        var signed = ManagedSigner.Sign(signingCase, CompatibilityServer.Address);

        var result = WindowsBaseline.ToStored(signed == null ? null : Fingerprint.Create(signingCase.Extension, signed));

        var windows = WindowsBaseline.Get(signingCase.Name);
        switch (signingCase.Deviation)
        {
            case Deviation.None:
                result.Should().Be(windows, "SigningServer and Windows have to write the same. The tests on Windows show the differences");
                break;
            case Deviation.ManagedRefuses:
                result.Should().Be(WindowsBaseline.Refused, signingCase.Reason);
                windows.Should().NotBe(WindowsBaseline.Refused, "this is a known difference to Windows");
                break;
            case Deviation.WindowsRefuses:
                result.Should().NotBe(WindowsBaseline.Refused, signingCase.Reason);
                windows.Should().Be(WindowsBaseline.Refused, "this is a known difference to Windows");
                break;
            default:
                result.Should().NotBe(WindowsBaseline.Refused).And.NotBe(windows, "this is a known difference to Windows: {0}", signingCase.Reason);
                break;
        }

        if (signed != null)
        {
            ManagedSigner.IsSigned(signingCase.Extension, signed).Should().BeTrue();
        }
    }

    [Test]
    public void ManifestIsTheOneOfWindows([ValueSource(typeof(ManifestCase), nameof(ManifestCase.All))] object manifestCase)
    {
        var manifest = (ManifestCase)manifestCase;

        WindowsBaseline.ToStored(ManifestCase.Normalize(manifest.Sign(CompatibilityServer.Address))).Should().Be(WindowsBaseline.Get(manifest.BaselineName));
    }

    [Test]
    public void ChangesAreFoundAsByWindows([ValueSource(typeof(ChangedFiles), nameof(ChangedFiles.All))] object changedFiles)
    {
        var files = (ChangedFiles)changedFiles;

        files.ShouldMatchWindows(files.Check(content => ManagedSigner.IsSigned(files.Extension, content)), WindowsBaseline.Get(files.BaselineName));
    }

    [Test]
    public void NamesAreUnique() => SigningCases.All.Select(c => c.Name).Should().OnlyHaveUniqueItems();
}
