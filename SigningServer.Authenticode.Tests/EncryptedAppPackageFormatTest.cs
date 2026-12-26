using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.Catalogs;
using SigningServer.Authenticode.Formats;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Tests;

public class EncryptedAppPackageFormatTest
{
    private const int SignatureField = 38;
    private const int CatalogField = 56;

    private static readonly FormatTester Format = new(new EncryptedAppPackageFormat());
    private static readonly byte[] Catalog = CreateCatalog();

    #region Packages

    [TestCase("SHA256", 184)]
    [TestCase("SHA384", 264)]
    [TestCase("SHA512", 344)]
    public async Task DigestsCoverEverythingExceptThePlacesOfCatalogAndSignature(string algorithm, int length)
    {
        var hash = new HashAlgorithmName(algorithm);
        var signer = new AuthenticodeSigner(TestCertificates.Rsa, TestCertificates.GetPrivateKey(TestCertificates.Rsa), hash);
        var package = new TestEncryptedPackage { HashAlgorithm = hash }.ToArray();

        var signed = await Format.SignAsync(package, signer);

        var content = ReadSignature(signed, 0);
        content.DataType.Should().Be("1.3.6.1.4.1.311.2.1.30");
        Convert.ToHexString(content.Data.Span).Should().Be("3027" + "020401000000" + "0410DEC678CFA2649947B50689ADFF5D16D6" + "020100020100020100020100020100");
        content.Digest.Length.Should().Be(length);
        content.Digest.ToArray().Should().Equal(ComputeDigests(signed, 0, hash, null));
        Format.IsSigned(signed).Should().BeTrue();
    }

    [Test]
    public async Task SignatureIsAppendedAndOnlyItsPlaceInTheHeaderChanges()
    {
        var package = new TestEncryptedPackage().ToArray();

        var signed = await Format.SignAsync(package);

        var signature = ReadPart(signed, SignatureField);
        signature.Offset.Should().Be(package.Length);
        signature.End.Should().Be(signed.Length);
        signature.Content[..4].Should().Equal("PKCX"u8.ToArray());
        var restored = signed[..package.Length];
        restored.AsSpan(SignatureField, 18).Clear();
        restored.Should().Equal(package);
    }

    [Test]
    public async Task ExistingCatalogIsSigned()
    {
        var package = new TestEncryptedPackage { Catalog = Catalog }.ToArray();

        var signed = await Format.SignAsync(package);

        var catalog = ReadPart(signed, CatalogField);
        catalog.Offset.Should().Be(GetEnd(signed));
        ReadPart(signed, SignatureField).Offset.Should().Be(catalog.End);
        var message = new SignedCms();
        message.Decode(catalog.Content);
        message.CheckSignature(verifySignatureOnly: true);
        message.ContentInfo.Content.Should().Equal(ReadTrustList(Catalog));
        ReadSignature(signed, 0).Digest.ToArray().Should().Equal(ComputeDigests(signed, 0, HashAlgorithmName.SHA256, catalog.Content));
        Format.IsSigned(signed).Should().BeTrue();
        Format.IsSigned(package).Should().BeFalse();
    }

    [Test]
    public async Task ExistingSignatureIsReplaced()
    {
        var package = new TestEncryptedPackage { Catalog = Catalog }.ToArray();
        var signed = await Format.SignAsync(package);

        (await Format.SignAsync(signed)).Should().Equal(signed);
    }

    [Test]
    public async Task RemovingTheSignatureRestoresTheFile()
    {
        var package = new TestEncryptedPackage().ToArray();
        var packageWithCatalog = new TestEncryptedPackage { Catalog = Catalog }.ToArray();

        Format.RemoveSignature(await Format.SignAsync(package)).Should().Equal(package);
        Format.RemoveSignature(await Format.SignAsync(packageWithCatalog)).Should().Equal(packageWithCatalog);
        Format.RemoveSignature(packageWithCatalog).Should().Equal(packageWithCatalog);
    }

    [Test]
    public async Task UncompressedSignaturesAreRecognized()
    {
        var signed = await Format.SignAsync(new TestEncryptedPackage().ToArray());
        var (offset, _, content) = ReadPart(signed, SignatureField);

        signed = [.. signed[..offset], .. content];
        signed[SignatureField + 8] = 0;
        BitConverter.TryWriteBytes(signed.AsSpan(SignatureField + 14), content.Length);

        Format.IsSigned(signed).Should().BeTrue();
    }

    [Test]
    public async Task ChangedPackagesAreNotSigned()
    {
        var signed = await Format.SignAsync(new TestEncryptedPackage { Catalog = Catalog }.ToArray());
        var headerSize = BitConverter.ToInt32(signed, 4);

        foreach (var offset in new[] { 8, 90, headerSize - 1, headerSize + 2000, GetEnd(signed) - 1, ReadPart(signed, CatalogField).Offset + 100 })
        {
            var changed = signed.ToArray();
            changed[offset] ^= 1;
            IsSigned(changed).Should().BeFalse($"the byte {offset} is signed");
        }

        static bool IsSigned(byte[] file)
        {
            try
            {
                return Format.IsSigned(file);
            }
            catch (InvalidDataException)
            {
                return false;
            }
        }
    }

    [Test]
    public async Task FileIsUnchangedIfSigningFails()
    {
        await Format.ShouldBeUnchangedIfSigningFails(new TestEncryptedPackage
        {
            Publisher = TestCertificates.Expired.Subject, Packages = [new TestEncryptedPackage { Publisher = TestCertificates.Expired.Subject, Catalog = Catalog }]
        }.ToArray());
    }

    #endregion

    #region Bundles

    [Test]
    public async Task PackagesInABundleAreSigned()
    {
        var bundle = new TestEncryptedPackage { Packages = [new TestEncryptedPackage { Catalog = Catalog }, null, new TestEncryptedPackage()] }.ToArray();

        var signed = await Format.SignAsync(bundle);

        var first = BitConverter.ToInt32(signed, 4);
        var second = first + GetEnd(signed.AsSpan(first));
        var end = GetEnd(signed);
        var parts = new[] { ReadPart(signed, first + CatalogField), ReadPart(signed, first + SignatureField), ReadPart(signed, second + SignatureField), ReadPart(signed, SignatureField) };
        parts.Select(p => p.Offset).Should().Equal(parts.Select(p => p.End).Prepend(end).SkipLast(1));
        parts[^1].End.Should().Be(signed.Length);

        ReadSignature(signed, first).Digest.ToArray().Should().Equal(ComputeDigests(signed, first, HashAlgorithmName.SHA256, parts[0].Content));
        ReadSignature(signed, second).Digest.ToArray().Should().Equal(ComputeDigests(signed, second, HashAlgorithmName.SHA256, null));
        var content = ReadSignature(signed, 0);
        content.Digest.ToArray().Should().Equal(ComputeDigests(signed, 0, HashAlgorithmName.SHA256, signed[end..parts[^1].Offset]));
        Convert.ToHexString(content.Data.Span).Should().Contain("0C4FD0D1BA9A0D43B0E4D7E96ACCE66C");
        Format.IsSigned(signed).Should().BeTrue();
        Format.RemoveSignature(signed).Should().Equal(bundle);
    }

    [Test]
    public async Task BundlesWithoutPackagesHaveNoCatalogDigest()
    {
        var signed = await Format.SignAsync(new TestEncryptedPackage { Packages = [null] }.ToArray());

        ReadSignature(signed, 0).Digest.ToArray().Should().Equal(ComputeDigests(signed, 0, HashAlgorithmName.SHA256, null));
        Format.IsSigned(signed).Should().BeTrue();
    }

    #endregion

    #region Rejected Files

    [Test]
    public void PublisherHasToBeTheSubjectOfTheCertificate()
    {
        const string message = "*publisher*'CN=Other'*'CN=Test RSA'*";
        var other = new TestEncryptedPackage { Publisher = "CN=Other" };
        Format.ShouldBeRejected(other.ToArray(), message);
        Format.ShouldBeRejected(new TestEncryptedPackage { Packages = [other] }.ToArray(), message);
    }

    [Test]
    public void HashAlgorithmHasToBeTheOneOfThePackage()
    {
        Format.ShouldBeRejected(new TestEncryptedPackage { HashAlgorithm = HashAlgorithmName.SHA512 }.ToArray(), "*created with SHA512*");
    }

    [Test]
    public void ContentHasToMatchTheBlockMap()
    {
        var package = new TestEncryptedPackage().ToArray();
        var files = BitConverter.ToInt32(package, 14);
        var lastEncryptedFile = BitConverter.ToInt32(package, files + 2 * 40 + 16);

        package[lastEncryptedFile + 511] ^= 1; // padding of a file with 23 bytes

        Format.ShouldBeRejected(package, "*'file2.bin'*match the block map*");
    }

    [Test]
    public void OtherFilesAreRejected()
    {
        Format.ShouldBeRejected([], "*");
        Format.ShouldBeRejected(new byte[100], "*not an encrypted package*");
        Format.ShouldBeRejected(new TestPackage().ToArray(), "*not an encrypted package*");
        Format.ShouldBeRejected([.. new TestEncryptedPackage().ToArray(), 0], "*damaged*");
    }

    [TestCase(4, TestName = "Header size")]
    [TestCase(12, TestName = "Version")]
    [TestCase(14, TestName = "Footer offset")]
    [TestCase(22, TestName = "Footer size")]
    [TestCase(30, TestName = "Number of files")]
    [TestCase(SignatureField, TestName = "Signature offset")]
    [TestCase(SignatureField + 8, TestName = "Signature compression")]
    [TestCase(CatalogField, TestName = "Catalog offset")]
    [TestCase(CatalogField + 14, TestName = "Catalog size")]
    [TestCase(74, TestName = "Number of files without the block map")]
    public void DamagedHeadersAreRejected(int offset)
    {
        var package = new TestEncryptedPackage { Catalog = Catalog }.ToArray();
        package[offset] ^= 2;
        Format.ShouldBeRejected(package, "*");
    }

    [Test]
    public void BundlesWithOwnCatalogAreRejected()
    {
        Format.ShouldBeRejected(new TestEncryptedPackage { Packages = [new TestEncryptedPackage()], Catalog = Catalog }.ToArray(), "*damaged*");
    }

    [Test]
    public void HeaderHasToContainTheHashOfTheBlockMap()
    {
        var package = new TestEncryptedPackage().ToArray();
        package[BitConverter.ToInt32(package, 4) - 1] ^= 1;
        Format.ShouldBeRejected(package, "*damaged*");
    }

    [TestCase(0, TestName = "Footer entry: mark")]
    [TestCase(2, TestName = "Footer entry: size")]
    [TestCase(4, TestName = "Footer entry: key")]
    [TestCase(6, TestName = "Footer entry: compression")]
    [TestCase(16, TestName = "Footer entry: offset")]
    [TestCase(24, TestName = "Footer entry: length")]
    [TestCase(39, TestName = "Footer entry: stored length")]
    public void DamagedFootersAreRejected(int offset)
    {
        var bundle = new TestEncryptedPackage { Packages = [new TestEncryptedPackage()] }.ToArray();
        bundle[BitConverter.ToInt32(bundle, 14) + offset] ^= 2;
        Format.ShouldBeRejected(bundle, "*");
    }

    #endregion

    private static byte[] ComputeDigests(byte[] file, int start, HashAlgorithmName hash, byte[]? catalog)
    {
        var headerSize = BitConverter.ToInt32(file, start + 4);
        var footer = start + BitConverter.ToInt32(file, start + 14);
        var end = start + GetEnd(file.AsSpan(start));
        var blockMap = file[(start + BitConverter.ToInt32(file, end - 24))..footer];
        byte[] digests =
        [
            .. "EAPX"u8,
            .. "AXEH"u8, .. Hash([.. file[start..(start + SignatureField)], .. file[(start + CatalogField + 18)..(start + headerSize)]]),
            .. "AXEF"u8, .. Hash(file[footer..end]),
            .. "AXEB"u8, .. Hash(blockMap),
            .. "AXPC"u8, .. Hash(file[(start + headerSize)..footer]),
            .. "AXBM"u8, .. Hash(Decompress(blockMap))
        ];
        return catalog == null ? digests : [.. digests, .. "AXCI"u8, .. Hash(catalog)];

        byte[] Hash(byte[] data) => CryptographicOperations.HashData(hash, data);
    }

    private static int GetEnd(ReadOnlySpan<byte> package) => BitConverter.ToInt32(package[14..]) + BitConverter.ToInt32(package[22..]);

    private static (int Offset, int End, byte[] Content) ReadPart(byte[] file, int field)
    {
        var (offset, length, storedLength) = (BitConverter.ToInt32(file, field), BitConverter.ToInt32(file, field + 10), BitConverter.ToInt32(file, field + 14));
        file[field + 8].Should().Be(1);
        var content = Decompress(file[offset..(offset + storedLength)]);
        content.Should().HaveCount(length);
        return (offset, offset + storedLength, content);
    }

    private static SpcIndirectDataContent ReadSignature(byte[] file, int start) =>
        SpcIndirectDataContent.FromSignature(ReadPart(file, start + SignatureField).Content.AsSpan(4));

    private static byte[] Decompress(byte[] data)
    {
        using var deflate = new DeflateStream(new MemoryStream(data), CompressionMode.Decompress);
        using var content = new MemoryStream();
        deflate.CopyTo(content);
        return content.ToArray();
    }

    private static byte[] ReadTrustList(byte[] catalog)
    {
        var message = new SignedCms();
        message.Decode(catalog);
        return message.ContentInfo.Content;
    }

    private static byte[] CreateCatalog()
    {
        var catalog = new CatalogBuilder();
        catalog.AddImage(new MemoryStream(new TestImage().ToArray()));
        var signed = FormatTester.Rsa.SignAsync(catalog.Build(DateTimeOffset.UtcNow), default).GetAwaiter().GetResult();
        return new FormatTester(new CatalogFormat()).RemoveSignature(signed);
    }
}
