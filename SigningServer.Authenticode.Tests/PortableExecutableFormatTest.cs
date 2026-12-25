using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.Formats;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Tests;

public class PortableExecutableFormatTest
{
    private static readonly PortableExecutableFormat Format = new();

    private static readonly AuthenticodeSigner Signer =
        new(TestCertificates.Rsa, TestCertificates.GetPrivateKey(TestCertificates.Rsa), HashAlgorithmName.SHA256);

    #region Digest

    [Test]
    public async Task DigestCoversEverythingExceptChecksumDirectoryEntryAndTable([Values] bool is64Bit)
    {
        var image = new TestImage { Is64Bit = is64Bit, Overlay = 16 };
        var bytes = image.ToArray();
        var (checksum, entry) = (image.ChecksumOffset, image.CertificateTableEntryOffset);

        var signed = await SignAsync(bytes);

        ReadDigest(image, signed).Should().Equal(SHA256.HashData(
            [.. bytes[..checksum], .. bytes[(checksum + 4)..entry], .. bytes[(entry + 8)..]]));
    }

    [Test]
    public async Task DigestCoversThePaddingInFrontOfTheTable([Range(1, 7)] int overlay)
    {
        var image = new TestImage { Overlay = overlay };
        var bytes = image.ToArray();

        var signed = await SignAsync(bytes);

        ReadDigest(image, signed).Should().Equal(ReadDigest(image, await SignAsync([.. bytes, .. new byte[8 - overlay]])));
        IsSigned(signed).Should().BeTrue();
    }

    [Test]
    public async Task DigestCoversGapsBetweenSections()
    {
        var signed = await SignAsync(new TestImage { Gap = 32 }.ToArray());

        signed[TestImage.HeadersSize + TestImage.SectionSize + 8] ^= 1;

        IsSigned(signed).Should().BeFalse();
    }

    #endregion

    #region Writing

    [Test]
    public async Task TableHasOnePaddedCertificateAtTheEndOfTheFile([Values(0, 3, 8)] int overlay)
    {
        var image = new TestImage { Overlay = overlay };
        var bytes = image.ToArray();

        var signed = await SignAsync(bytes);

        var (offset, size) = ReadTableEntry(image, signed);
        offset.Should().Be((bytes.Length + 7) / 8 * 8);
        (offset + size).Should().Be(signed.Length);
        (size % 8).Should().Be(0);
        BinaryPrimitives.ReadInt32LittleEndian(signed.AsSpan(offset)).Should().Be(size);
        signed[(offset + 4)..(offset + 8)].Should().Equal(0x00, 0x02, 0x02, 0x00);
        signed[bytes.Length..offset].Should().Equal(new byte[offset - bytes.Length]);
    }

    [Test]
    public async Task ChecksumIsUpdated([Values(0, 3)] int overlay)
    {
        var image = new TestImage { Overlay = overlay };

        var signed = await SignAsync(image.ToArray());
        var unsigned = RemoveSignature(signed);

        foreach (var file in new[] { signed, unsigned })
        {
            var checksum = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(image.ChecksumOffset));
            file.AsSpan(image.ChecksumOffset, 4).Clear();
            checksum.Should().Be(PortableExecutableFormat.ComputeChecksum(new MemoryStream(file)));
        }
    }

    [Test]
    public void ChecksumOfTheExampleInTheSpecification()
    {
        PortableExecutableFormat.ComputeChecksum(new MemoryStream([0xFF, 0xFF, 0x02, 0x00, 0xFF])).Should().Be(0x0106);
    }

    [Test]
    public async Task ExistingSignatureIsReplaced()
    {
        var bytes = new TestImage { Overlay = 3 }.ToArray();
        var other = new AuthenticodeSigner(TestCertificates.EcP256, TestCertificates.GetPrivateKey(TestCertificates.EcP256), HashAlgorithmName.SHA512);

        var resigned = await SignAsync(await SignAsync(bytes, other));

        resigned.Should().Equal(await SignAsync(bytes));
    }

    [Test]
    public async Task AllCertificatesOfTheTableAreReplaced()
    {
        var image = new TestImage();
        var signed = await SignAsync(image.ToArray());

        var resigned = await SignAsync(AppendCertificate(image, signed, 0x0EF1));

        resigned.Should().Equal(signed);
    }

    [Test]
    public async Task FileIsUnchangedIfSigningFails()
    {
        var bytes = new TestImage { Overlay = 3 }.ToArray();
        using var file = TestImage.ToStream(bytes);
        var signer = new AuthenticodeSigner(TestCertificates.Expired, TestCertificates.GetPrivateKey(TestCertificates.Expired), HashAlgorithmName.SHA256);

        var sign = () => Format.SignAsync(file, signer, default);

        await sign.Should().ThrowAsync<CryptographicException>();
        file.ToArray().Should().Equal(bytes);
    }

    [Test]
    public async Task RemovingTheSignatureKeepsOnlyThePadding()
    {
        var image = new TestImage { Overlay = 3 };
        var bytes = image.ToArray();

        var removed = RemoveSignature(await SignAsync(bytes));

        removed.AsSpan(image.ChecksumOffset, 4).Clear();
        removed.Should().Equal([.. bytes, 0, 0, 0, 0, 0]);
    }

    [Test]
    public void RemovingFromAnUnsignedFileChangesNothing()
    {
        var bytes = new TestImage().ToArray();

        RemoveSignature(bytes).Should().Equal(bytes);
    }

    #endregion

    #region Detection

    [Test]
    public async Task ChangedFileIsNotSigned()
    {
        var signed = await SignAsync(new TestImage().ToArray());
        IsSigned(signed).Should().BeTrue();

        signed[TestImage.HeadersSize] ^= 1;

        IsSigned(signed).Should().BeFalse();
    }

    [Test]
    public async Task OnlyTheFirstCertificateCounts()
    {
        var image = new TestImage();
        var signed = await SignAsync(image.ToArray());

        IsSigned(AppendCertificate(image, signed, 0x0EF1)).Should().BeTrue();

        signed[ReadTableEntry(image, signed).Offset + 6] = 1;
        IsSigned(signed).Should().BeFalse();
    }

    [Test]
    public async Task OldRevisionIsAccepted()
    {
        var image = new TestImage();
        var signed = await SignAsync(image.ToArray());

        signed[ReadTableEntry(image, signed).Offset + 5] = 1;

        IsSigned(signed).Should().BeTrue();
    }

    #endregion

    #region Rejected Files

    [Test]
    public void FilesOfOtherFormatsAreRejected()
    {
        ShouldBeRejected([], "*incomplete*");
        ShouldBeRejected(new byte[1024], "*not a PE image*");

        var unknownMagic = new TestImage().ToArray();
        unknownMagic[0x40 + 24] = 0x07;
        ShouldBeRejected(unknownMagic, "*0x107*");
    }

    [Test]
    public void ImagesWithoutSpaceForTheDirectoryEntryAreRejected()
    {
        ShouldBeRejected(new TestImage { DirectoryCount = 4 }.ToArray(), "*no space*");
        ShouldBeRejected(new TestImage { OptionalHeaderSize = 96 + 4 * 8 }.ToArray(), "*no space*");
    }

    [Test]
    public async Task ImagesWithFiveDirectoriesAreAccepted()
    {
        IsSigned(await SignAsync(new TestImage { DirectoryCount = 5 }.ToArray())).Should().BeTrue();
    }

    [Test]
    public void ImagesWithIncompleteSectionsAreRejected()
    {
        ShouldBeRejected(new TestImage { MissingSectionBytes = 1 }.ToArray(), "*sections*incomplete*");
    }

    [Test]
    public async Task DataBehindTheTableIsRejected()
    {
        ShouldBeRejected([.. await SignAsync(new TestImage().ToArray()), 0], "*not at the end*");
    }

    [Test]
    public async Task TableOutsideOfTheFileIsRejected()
    {
        ShouldBeRejected((await SignAsync(new TestImage().ToArray()))[..^8], "*not at the end*");
    }

    #endregion

    private static async Task<byte[]> SignAsync(byte[] image, AuthenticodeSigner? signer = null)
    {
        using var file = TestImage.ToStream(image);
        await Format.SignAsync(file, signer ?? Signer, default);
        return file.ToArray();
    }

    private static byte[] RemoveSignature(byte[] image)
    {
        using var file = TestImage.ToStream(image);
        Format.RemoveSignature(file);
        return file.ToArray();
    }

    private static bool IsSigned(byte[] image) => Format.IsSigned(new MemoryStream(image));

    private static void ShouldBeRejected(byte[] image, string message)
    {
        var sign = () => SignAsync(image);
        sign.Should().ThrowAsync<InvalidDataException>().WithMessage(message).Wait();
    }

    private static (int Offset, int Size) ReadTableEntry(TestImage image, byte[] bytes) => (
        BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(image.CertificateTableEntryOffset)),
        BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(image.CertificateTableEntryOffset + 4)));

    private static byte[] AppendCertificate(TestImage image, byte[] signed, ushort type)
    {
        byte[] result = [.. signed, 16, 0, 0, 0, 0, 2, (byte)type, (byte)(type >> 8), .. new byte[8]];
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(image.CertificateTableEntryOffset + 4), ReadTableEntry(image, signed).Size + 16);
        return result;
    }

    private static byte[] ReadDigest(TestImage image, byte[] signed) =>
        SpcIndirectDataContent.FromSignature(signed.AsSpan(ReadTableEntry(image, signed).Offset + 8)).Digest.ToArray();
}
