using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.CompoundFiles;
using SigningServer.Authenticode.Formats;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Tests;

public class InstallerFormatTest
{
    private const string Signature = "\u0005DigitalSignature";
    private const string PropertiesDigest = "\u0005MsiDigitalSignatureEx";
    private const long Time = 0x01DC00000000AA00;

    /// <summary>The worked example of Docs/authenticode/installer.md.</summary>
    private static readonly TestCompoundFile Example = TestCompoundFile.CreatePackage(
        new("a", Encoding.ASCII.GetBytes("content of a")),
        new("\u0005A", Encoding.ASCII.GetBytes("before the extended stream")),
        new("S")
        {
            ClassId = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray(), State = 3, Created = Time, Modified = Time,
            Children = [new("i", Encoding.ASCII.GetBytes("inner")), new(Signature, Encoding.ASCII.GetBytes("x"))]
        });

    private static readonly FormatTester Format = new(new InstallerFormat());

    [Test]
    public async Task DigestsOfTheWorkedExample([Values(512, 4096)] int sectorSize)
    {
        var signed = await Format.SignAsync(Example.ToArray(sectorSize));

        Convert.ToHexString(ReadStream(signed, PropertiesDigest)!).Should().Be("2621B73C28E912B70C84A9747EA9F630F8CA32DDEC591C613F586B23BF011597");
        var content = SpcIndirectDataContent.FromSignature(ReadStream(signed, Signature));
        Convert.ToHexString(content.Digest.Span).Should().Be("C581D41FBC435E4CAF79A0AE624CF028ACDCEB214CF1422FB29B1CA8C26C28A7");
        content.DataType.Should().Be("1.3.6.1.4.1.311.2.1.30");
        Convert.ToHexString(content.Data.Span).Should().Be("30240201020410F1100C0000000000C000000000000046020100020100020100020100020100");
        Format.IsSigned(signed).Should().BeTrue();
    }

    [Test]
    public async Task NamesAreSortedByTheirBytes()
    {
        // As characters the order would be A, B, U+0100, and in the file it is A, B, U+0100, AB.
        var package = TestCompoundFile.CreatePackage(new("A", [1]), new("AB", [2]), new("B", [3]), new("\u0100", [4]));

        var signed = await Format.SignAsync(package.ToArray());

        byte[] content = [4, .. ReadStream(signed, PropertiesDigest)!, 1, 2, 3, .. TestCompoundFile.PackageClassId];
        SpcIndirectDataContent.FromSignature(ReadStream(signed, Signature)!).Digest.ToArray()
            .Should().Equal(SHA256.HashData(content));
    }

    [Test]
    public async Task ExistingSignatureIsReplaced()
    {
        var resigned = await Format.SignAsync(await Format.SignAsync(Example.ToArray(), FormatTester.Ecdsa));

        ReadStream(resigned, Signature).Should().Equal(ReadStream(await Format.SignAsync(Example.ToArray()), Signature));
    }

    [Test]
    public async Task RemovingTheSignatureKeepsStreamsOfOtherStorages()
    {
        var removed = CompoundFile.Read(new MemoryStream(Format.RemoveSignature(await Format.SignAsync(Example.ToArray()))));

        removed.GetChildren(removed.Root).Select(c => c.Name).Should().BeEquivalentTo("a", "\u0005A", "S");
        removed.GetChildren(removed.GetChildren(removed.Root).Single(c => c.IsStorage)).Select(c => c.Name).Should().BeEquivalentTo("i", Signature);
    }

    [Test]
    public void RemovingFromAnUnsignedPackageChangesNothing()
    {
        Format.RemoveSignature(Example.ToArray()).Should().Equal(Example.ToArray());
    }

    [Test]
    public async Task ChangedPackagesAreNotSigned()
    {
        await ShouldNotBeSignedAfter((storage, streams) => streams[0] = streams[0] with { Content = [1] });
        await ShouldNotBeSignedAfter((storage, streams) => streams[0] = streams[0] with { Name = "aa" });
        await ShouldNotBeSignedAfter((storage, streams) => streams[0] = streams[0] with { Created = 1 });
        await ShouldNotBeSignedAfter((storage, streams) => streams[storage] = streams[storage] with { State = 4 });

        async Task ShouldNotBeSignedAfter(Action<int, TestCompoundFile[]> change)
        {
            var signed = await Format.SignAsync(Example.ToArray());
            TestCompoundFile[] children =
            [
                .. Example.Children, new(Signature, ReadStream(signed, Signature)), new(PropertiesDigest, ReadStream(signed, PropertiesDigest))
            ];
            Format.IsSigned(TestCompoundFile.CreatePackage(children).ToArray()).Should().BeTrue();
            change(2, children);
            Format.IsSigned(TestCompoundFile.CreatePackage(children).ToArray()).Should().BeFalse();
        }
    }

    [Test]
    public async Task IncompleteOrExtendedFilesAreNotSigned()
    {
        var signed = await Format.SignAsync(Example.ToArray());

        Format.IsSigned(signed[..^1]).Should().BeFalse();
        Format.IsSigned([.. signed, 0]).Should().BeFalse();
    }

    [Test]
    public async Task FileIsUnchangedIfSigningFails()
    {
        await Format.ShouldBeUnchangedIfSigningFails(Example.ToArray());
    }

    [Test]
    public void OtherFilesAreRejected()
    {
        Format.ShouldBeRejected(new byte[1024], "*not a compound file*");
        Format.ShouldBeRejected((Example with { ClassId = new byte[16] }).ToArray(), "*not a Windows Installer package*");
    }

    [Test]
    public void EmptyStoragesAreRejected()
    {
        Format.ShouldBeRejected((Example with { Children = [.. Example.Children, new("Empty")] }).ToArray(), "*'Empty' is empty*");
    }

    private static byte[]? ReadStream(byte[] package, string name)
    {
        var file = CompoundFile.Read(new MemoryStream(package));
        return file.FindStream(name) is { } stream ? file.ReadContent(stream) : null;
    }
}
