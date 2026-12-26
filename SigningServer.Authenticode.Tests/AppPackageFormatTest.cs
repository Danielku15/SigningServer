using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;
using System.Threading.Tasks;
using System.Xml.Linq;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.AppPackages;
using SigningServer.Authenticode.Formats;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Tests;

public class AppPackageFormatTest
{
    private const string Signature = "AppxSignature.p7x";
    private const string Catalog = "AppxMetadata/CodeIntegrity.cat";

    private static readonly FormatTester Format = new(new AppPackageFormat());

    private static readonly TestPackage PackageWithImage = new()
    {
        Files = [("app.exe", new TestImage().ToArray()), ("data.txt", TestPackage.CreateContent(10)), ("text.exe", "MZ is no image"u8.ToArray())]
    };

    #region Packages

    [Test]
    public async Task SignatureIsTheLastFile()
    {
        var package = new TestPackage().ToArray();

        var signed = await Format.SignAsync(package);

        var files = ReadFiles(signed);
        files.Keys.Should().Equal("Data/big%20file.txt", "empty.txt", TestPackage.Manifest, TestPackage.BlockMap, TestPackage.ContentTypes, Signature);
        foreach (var (name, content) in ReadFiles(package).Where(f => f.Key != TestPackage.ContentTypes))
        {
            files[name].Should().Equal(content);
        }

        files[Signature][..4].Should().Equal("PKCX"u8.ToArray());
        GetOverrides(files).Should().Equal($"/{Signature}: application/vnd.ms-appx.signature");
        Format.IsSigned(signed).Should().BeTrue();
    }

    [TestCase("SHA256", 148)]
    [TestCase("SHA384", 212)]
    [TestCase("SHA512", 276)]
    public async Task DigestsCoverTheFilesAndTheDirectoryWithoutTheSignature(string algorithm, int length)
    {
        var hash = new HashAlgorithmName(algorithm);
        var signer = new AuthenticodeSigner(TestCertificates.Rsa, TestCertificates.GetPrivateKey(TestCertificates.Rsa), hash);

        var signed = await Format.SignAsync(new TestPackage { HashAlgorithm = hash }.ToArray(), signer);

        var files = ReadFiles(signed);
        var content = SpcIndirectDataContent.FromSignature(files[Signature].AsSpan(4));
        content.DataType.Should().Be("1.3.6.1.4.1.311.2.1.30");
        Convert.ToHexString(content.Data.Span).Should().Be("3027" + "020401010000" + "04104BDFC50A07CEE24DB76E23C839A09FD1" + "020100020100020100020100020100");
        content.Digest.Length.Should().Be(length);

        var end = signed.AsSpan().LastIndexOf("PK\u0003\u0004"u8);
        var directory = signed.AsSpan().LastIndexOf("PK\u0001\u0002"u8);
        var directoryStart = (int)BinaryPrimitives.ReadInt64LittleEndian(signed.AsSpan(signed.Length - 22 - 20 - 8));
        var size = directory - directoryStart;
        byte[] unsignedDirectory =
        [
            .. signed[directoryStart..directory],
            .. "PK\u0006\u0006"u8, .. BitConverter.GetBytes(44L), 45, 0, 45, 0, .. new byte[8], .. BitConverter.GetBytes(5L), .. BitConverter.GetBytes(5L),
            .. BitConverter.GetBytes((long)size), .. BitConverter.GetBytes((long)end),
            .. "PK\u0006\u0007"u8, .. new byte[4], .. BitConverter.GetBytes((long)end + size), 1, 0, 0, 0,
            .. "PK\u0005\u0006"u8, .. new byte[4], .. Enumerable.Repeat((byte)0xFF, 12), 0, 0
        ];
        byte[] expected =
        [
            .. "APPX"u8, .. "AXPC"u8, .. Hash(signed[..end]), .. "AXCD"u8, .. Hash(unsignedDirectory),
            .. "AXCT"u8, .. Hash(files[TestPackage.ContentTypes]), .. "AXBM"u8, .. Hash(files[TestPackage.BlockMap])
        ];
        content.Digest.ToArray().Should().Equal(expected);

        byte[] Hash(byte[] data) => CryptographicOperations.HashData(hash, data);
    }

    [Test]
    public async Task ImagesAreListedInASignedCatalog()
    {
        var files = ReadFiles(await Format.SignAsync(PackageWithImage.ToArray()));

        files.Keys.Skip(files.Count - 3).Should().Equal(TestPackage.ContentTypes, Catalog, Signature);
        GetOverrides(files).Should().Equal($"/{Signature}: application/vnd.ms-appx.signature", $"/{Catalog}: application/vnd.ms-pkiseccat");
        var catalog = new SignedCms();
        catalog.Decode(files[Catalog]);
        catalog.CheckSignature(verifySignatureOnly: true);
        using var image = new MemoryStream(new TestImage().ToArray());
        var list = Convert.ToHexString(catalog.ContentInfo.Content);
        list.Should().Contain("0420" + Convert.ToHexString(PortableExecutableFormat.ComputeDigest(image, HashAlgorithmName.SHA256)));
        SpcIndirectDataContent.FromSignature(files[Signature].AsSpan(4)).Digest.Length.Should().Be(184);
    }

    [Test]
    public async Task ExistingSignatureIsReplaced()
    {
        var resigned = ReadFiles(await Format.SignAsync(await Format.SignAsync(PackageWithImage.ToArray())));

        resigned.Keys.Should().Equal(ReadFiles(await Format.SignAsync(PackageWithImage.ToArray())).Keys);
        GetOverrides(resigned).Should().HaveCount(2);
    }

    [Test]
    public async Task RemovingTheSignatureRestoresTheFiles()
    {
        var files = ReadFiles(Format.RemoveSignature(await Format.SignAsync(PackageWithImage.ToArray())));

        files.Keys.Should().Equal(ReadFiles(PackageWithImage.ToArray()).Keys);
        GetOverrides(files).Should().BeEmpty();
    }

    [Test]
    public async Task ContentTypesAreMovedToTheEnd()
    {
        var package = new TestPackage();
        var files = ReadFiles(package.ToArray());
        var reordered = TestPackage.CreateArchive([(TestPackage.ContentTypes, files[TestPackage.ContentTypes]), .. files.Where(f => f.Key != TestPackage.ContentTypes).Select(f => (f.Key, f.Value))]);

        var signed = await Format.SignAsync(reordered);

        ReadFiles(signed).Keys.Skip(files.Count - 1).Should().Equal(TestPackage.ContentTypes, Signature);
        Format.IsSigned(signed).Should().BeTrue();
    }

    [Test]
    public async Task ChangedPackagesAreNotSigned()
    {
        var signed = await Format.SignAsync(new TestPackage().ToArray());

        Format.IsSigned([.. signed, 0]).Should().BeFalse();
        signed[40] ^= 1;
        Format.IsSigned(signed).Should().BeFalse();
        Format.IsSigned(new TestPackage().ToArray()).Should().BeFalse();
    }

    [Test]
    public async Task FileIsUnchangedIfSigningFails()
    {
        await Format.ShouldBeUnchangedIfSigningFails(new TestPackage { Publisher = TestCertificates.Expired.Subject }.ToArray());
    }

    #endregion

    #region Bundles

    [Test]
    public async Task PackagesInABundleAreSigned()
    {
        var bundle = new TestPackage { Packages = [("a.msix", new TestPackage().ToArray()), ("b.msix", PackageWithImage.ToArray()), ("separate.msix", null)] };

        var signed = await Format.SignAsync(bundle.ToArray());

        var files = ReadFiles(signed);
        files.Keys.Should().Equal("a.msix", "b.msix", TestPackage.BundleManifest, TestPackage.BlockMap, TestPackage.ContentTypes, Signature);
        var packages = Parse(files[TestPackage.BundleManifest]).Root!.Descendants().Where(e => e.Name.LocalName == "Package").ToArray();
        foreach (var package in packages.Take(2))
        {
            var offset = (int)package.Attribute("Offset")!;
            var content = signed[offset..(offset + (int)package.Attribute("Size")!)];
            content.Should().Equal(files[(string)package.Attribute("FileName")!]);
            Format.IsSigned(content).Should().BeTrue();
        }

        packages[2].Attribute("Offset").Should().BeNull();
        Convert.ToHexString(SpcIndirectDataContent.FromSignature(files[Signature].AsSpan(4)).Data.Span).Should().Contain("B3585F0FDEAA9A4BA43495742D92ECEB");
        Format.IsSigned(signed).Should().BeTrue();
    }

    [Test]
    public async Task BlockMapOfABundleMatchesTheNewManifest()
    {
        var bundle = new TestPackage { Packages = [("a.msix", new TestPackage().ToArray())] };

        var resigned = await Format.SignAsync(await Format.SignAsync(bundle.ToArray()));

        var files = ReadFiles(resigned);
        var entry = Parse(files[TestPackage.BlockMap]).Root!.Elements().Single();
        ((string)entry.Attribute("Name")!).Should().Be("AppxMetadata\\AppxBundleManifest.xml");
        ((int)entry.Attribute("Size")!).Should().Be(files[TestPackage.BundleManifest].Length);
        ((int)entry.Attribute("LfhSize")!).Should().Be(30 + TestPackage.BundleManifest.Length);
        entry.Elements().Single().Attributes().Select(a => a.ToString()).Should().Equal($"Hash=\"{Convert.ToBase64String(SHA256.HashData(files[TestPackage.BundleManifest]))}\"");
    }

    [Test]
    public void BundlesWithMissingPackagesAreRejected()
    {
        var bundle = new TestPackage { Packages = [("a.msix", new TestPackage().ToArray())], Change = files => files.Where(f => f.Name != "a.msix") };

        Format.ShouldBeRejected(bundle.ToArray(), "*'a.msix' is missing*");
    }

    #endregion

    #region Rejected Files

    [Test]
    public void PublisherHasToBeTheSubjectOfTheCertificate()
    {
        const string message = "*publisher*'CN=Test RSA'*";
        Format.ShouldBeRejected(new TestPackage { Publisher = "CN=Other" }.ToArray(), message);
        Format.ShouldBeRejected(new TestPackage { Publisher = "CN=test rsa" }.ToArray(), message);
    }

    [Test]
    public void HashAlgorithmHasToBeTheOneOfThePackage()
    {
        Format.ShouldBeRejected(new TestPackage { HashAlgorithm = HashAlgorithmName.SHA512 }.ToArray(), "*created with SHA512*");
    }

    [Test]
    public void ContentHasToMatchTheBlockMap()
    {
        const string message = "*match the block map*";
        ShouldBeRejected(files => files.Select(f => f.Name == "empty.txt" ? (f.Name, [1]) : f), message);
        ShouldBeRejected(files => files.Select((f, i) => i == 0 ? (f.Name, [.. f.Content[..^1], 0xFF]) : f), message);
        ShouldBeRejected(files => files.Append(("other.txt", [])), message);
        ShouldBeRejected(files => files.Skip(1), "*'Data\\big file.txt' of the block map is missing*");

        static void ShouldBeRejected(Func<(string Name, byte[] Content)[], IEnumerable<(string, byte[])>> change, string message) =>
            Format.ShouldBeRejected(new TestPackage { Change = change }.ToArray(), message);
    }

    [Test]
    public void OtherFilesAreRejected()
    {
        Format.ShouldBeRejected([], "*not a package*");
        Format.ShouldBeRejected(new byte[100], "*not a package*");
        Format.ShouldBeRejected(TestPackage.CreateArchive([("a.txt", [])]), $"*'{TestPackage.Manifest}' is missing*");
        Format.ShouldBeRejected(TestPackage.CreateArchive([(TestPackage.Manifest, "no xml"u8.ToArray())]), $"*'{TestPackage.Manifest}'*damaged*");
        Format.ShouldBeRejected(TestPackage.CreateArchive([(TestPackage.Manifest, "<!DOCTYPE a [<!ENTITY b 'c'>]><a>&b;</a>"u8.ToArray())]), $"*'{TestPackage.Manifest}'*damaged*");
    }

    [Test]
    public void DamagedArchivesAreRejected()
    {
        var package = new TestPackage().ToArray();
        var directory = package.AsSpan().IndexOf("PK\u0001\u0002"u8);

        Reject(0, 0xFF); // local header
        Reject(directory, 0xFF); // central header
        Reject(directory + 8, 1); // encrypted
        Reject(directory + 10, 9); // unknown compression
        Reject(directory + 23, 0x7F); // compressed size
        Reject(directory + 45, 0x7F); // offset

        void Reject(int offset, byte value)
        {
            var damaged = package.ToArray();
            damaged[offset] = value;
            Format.ShouldBeRejected(damaged, "*");
        }
    }

    #endregion

    private static OrderedDictionary<string, byte[]> ReadFiles(byte[] package)
    {
        using var archive = new ZipArchive(new MemoryStream(package));
        var files = new OrderedDictionary<string, byte[]>();
        foreach (var entry in archive.Entries)
        {
            using var stream = entry.Open();
            using var content = new MemoryStream();
            stream.CopyTo(content);
            files.Add(entry.FullName, content.ToArray());
        }

        return files;
    }

    private static XDocument Parse(byte[] content) => XDocument.Parse(Encoding.UTF8.GetString(content));

    private static IEnumerable<string> GetOverrides(OrderedDictionary<string, byte[]> files) =>
        Parse(files[TestPackage.ContentTypes]).Root!.Elements().Where(e => e.Name.LocalName == "Override")
            .Select(e => $"{(string)e.Attribute("PartName")!}: {(string)e.Attribute("ContentType")!}").ToArray();
}
