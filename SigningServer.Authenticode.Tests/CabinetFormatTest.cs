using System;
using System.Buffers.Binary;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.Formats;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Tests;

public class CabinetFormatTest
{
    private const int CabinetSize = 8;
    private const int FilesOffset = 16;
    private const int Flags = 30;
    private const int ReserveSize = 36;
    private const int Reserve = 40;

    private static readonly FormatTester Format = new(new CabinetFormat());

    #region Writing

    [Test]
    public async Task ReservedAreaRefersToTheSignatureBehindTheCabinet()
    {
        var unsigned = new TestCabinet().ToArray();

        var signed = await Format.SignAsync(unsigned);

        var cabinetSize = ReadUInt32(signed, CabinetSize);
        cabinetSize.Should().Be(unsigned.Length + 24);
        (signed[Flags] & 4).Should().Be(4);
        signed[ReserveSize..(ReserveSize + 4)].Should().Equal(20, 0, 0, 0);
        signed[Reserve..(Reserve + 4)].Should().Equal(0, 0, 16, 0);
        ReadUInt32(signed, Reserve + 4).Should().Be(cabinetSize);
        ReadUInt32(signed, Reserve + 8).Should().Be(signed.Length - cabinetSize);
        signed[(Reserve + 12)..(Reserve + 20)].Should().Equal(new byte[8]);
        ((signed.Length - cabinetSize) % 8).Should().Be(0);
    }

    [Test]
    public async Task AllPositionsMoveWithTheHeader()
    {
        var cabinet = new TestCabinet { FolderReserve = [1, 2], Reserve = [], NextCabinet = "next.cab" };
        var unsigned = cabinet.ToArray();

        var signed = await Format.SignAsync(unsigned);

        const int distance = 20;
        ReadUInt32(signed, FilesOffset).Should().Be(ReadUInt32(unsigned, FilesOffset) + distance);
        for (var i = 0; i < 2; i++)
        {
            var folder = cabinet.FoldersOffset + i * cabinet.FolderEntrySize;
            ReadUInt32(signed, folder + distance).Should().Be(ReadUInt32(unsigned, folder) + distance);
            signed[(folder + distance + 4)..(folder + distance + 10)].Should().Equal(unsigned[(folder + 4)..(folder + 10)]);
        }

        signed[(ReadUInt32(signed, FilesOffset))..ReadUInt32(signed, CabinetSize)]
            .Should().Equal(unsigned[ReadUInt32(unsigned, FilesOffset)..]);
    }

    [Test]
    public async Task EmptyReservedAreasAreReplaced([Values(4, 20, 100, 6144)] int size)
    {
        var signed = await Format.SignAsync(new TestCabinet { Reserve = new byte[size] }.ToArray());

        signed.Should().Equal(await Format.SignAsync(new TestCabinet().ToArray()));
    }

    [Test]
    public async Task DataOfApplicationsIsKept()
    {
        var signed = await Format.SignAsync(new TestCabinet { Reserve = [3, 0, 2, 0, 0xA, 0xB, 0xC, 0xFF, 0xFF, 0] }.ToArray());

        ReadUInt32(signed, ReserveSize).Should().Be(24);
        signed[Reserve..(Reserve + 7)].Should().Equal(3, 0, 16, 0, 0xA, 0xB, 0xC);
        ReadUInt32(signed, Reserve + 7).Should().Be(ReadUInt32(signed, CabinetSize));
        Format.IsSigned(signed).Should().BeTrue();
    }

    [Test]
    public async Task ExistingSignatureIsReplaced()
    {
        var unsigned = new TestCabinet { Reserve = [1, 0, 0, 0, 0xA] }.ToArray();

        var resigned = await Format.SignAsync(await Format.SignAsync(unsigned, FormatTester.Ecdsa));

        resigned.Should().Equal(await Format.SignAsync(unsigned));
    }

    [Test]
    public async Task RemovingTheSignatureKeepsTheReservedArea()
    {
        var signed = await Format.SignAsync(new TestCabinet().ToArray());

        var removed = Format.RemoveSignature(signed);

        removed.Should().HaveCount(ReadUInt32(signed, CabinetSize));
        removed[(Reserve + 4)..(Reserve + 20)].Should().Equal(new byte[16]);
        Format.IsSigned(removed).Should().BeFalse();
        (await Format.SignAsync(removed)).Should().Equal(signed);
    }

    [Test]
    public async Task FileIsUnchangedIfSigningFails()
    {
        await Format.ShouldBeUnchangedIfSigningFails(new TestCabinet().ToArray());
    }

    #endregion

    #region Signed Content

    [Test]
    public async Task DigestExcludesChecksumReservedSizesAndReference()
    {
        var signed = await Format.SignAsync(new TestCabinet { Reserve = [2, 0, 0, 0, 0xA, 0xB], NextCabinet = "next.cab", CabinetIndex = 7 }.ToArray());
        var cabinetSize = ReadUInt32(signed, CabinetSize);
        var reserveEnd = Reserve + ReadUInt32(signed, ReserveSize);

        ReadContent(signed).Digest.ToArray().Should().Equal(SHA256.HashData(
        [
            .. signed[..4], .. signed[8..ReserveSize], .. signed[Reserve..(Reserve + 2)], 0xA, 0xB, .. signed[reserveEnd..cabinetSize]
        ]));
    }

    [Test]
    public async Task DataContainsTheDigestOfTheCabinetSize()
    {
        var signed = await Format.SignAsync(new TestCabinet().ToArray());

        var content = ReadContent(signed);

        content.DataType.Should().Be("1.3.6.1.4.1.311.2.1.28");
        Convert.ToHexString(content.Data.Span).Should().Be(
            "A1480410A6B586D5B4A12466AE05A217DA8E60D604343132" + "3030060A2B06010401823702050131220420" +
            Convert.ToHexString(SHA256.HashData(signed.AsSpan(CabinetSize, 4))));
    }

    [Test]
    public async Task ChangedCabinetIsNotSigned()
    {
        var signed = await Format.SignAsync(new TestCabinet().ToArray());
        Format.IsSigned(signed).Should().BeTrue();

        signed[ReadUInt32(signed, CabinetSize) - 1] ^= 1;

        Format.IsSigned(signed).Should().BeFalse();
    }

    #endregion

    #region Rejected Files

    [Test]
    public void OtherFilesAreRejected()
    {
        Format.ShouldBeRejected([], "*incomplete*");
        Format.ShouldBeRejected(new byte[100], "*not a cabinet*");
        Format.ShouldBeRejected(new TestCabinet().ToArray()[..^1], "*unknown data*");
    }

    [Test]
    public void UnknownReservedAreasAreRejected()
    {
        Format.ShouldBeRejected(new TestCabinet { Reserve = [0, 0] }.ToArray(), "*too small*");
        Format.ShouldBeRejected(new TestCabinet { Reserve = [1, 0, 1, 0, 0] }.ToArray(), "*unknown structure*");
        Format.ShouldBeRejected(new TestCabinet { Reserve = new byte[60001] }.ToArray(), "*too large*");
        Format.ShouldBeRejected(new TestCabinet { Reserve = [], DataReserveSize = 1 }.ToArray(), "*data blocks*");
    }

    [Test]
    public async Task UnknownDataIsRejected()
    {
        Format.ShouldBeRejected(new TestCabinet { Gap = 1 }.ToArray(), "*do not follow each other*");
        Format.ShouldBeRejected([.. new TestCabinet().ToArray(), 0], "*unknown data*");
        Format.ShouldBeRejected([.. await Format.SignAsync(new TestCabinet().ToArray()), 0], "*unknown data*");
    }

    [Test]
    public async Task NamesHaveUpTo256Characters()
    {
        Format.IsSigned(await Format.SignAsync(new TestCabinet { FileName = new string('a', 256) }.ToArray())).Should().BeTrue();
        Format.ShouldBeRejected(new TestCabinet { FileName = new string('a', 257) }.ToArray(), "*name*too long*");
    }

    #endregion

    private static int ReadUInt32(byte[] cabinet, int offset) => BinaryPrimitives.ReadInt32LittleEndian(cabinet.AsSpan(offset));

    private static SpcIndirectDataContent ReadContent(byte[] signed) =>
        SpcIndirectDataContent.FromSignature(signed.AsSpan(ReadUInt32(signed, CabinetSize)));
}
