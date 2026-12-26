using System;
using System.Buffers.Binary;
using System.Text;

namespace SigningServer.Authenticode.Tests;

/// <summary>
/// Builds small PE images.
/// </summary>
internal sealed class TestImage
{
    public const int HeadersSize = 0x200;
    public const int SectionSize = 0x200;

    private const int OptionalHeader = 0x40 + 24;
    private const int PageSize = 0x1000;

    public bool Is64Bit { get; init; }
    public int DirectoryCount { get; init; } = 16;

    /// <summary>The size of the optional header, or null for the size needed by the directories.</summary>
    public int? OptionalHeaderSize { get; init; }

    /// <summary>The size of a gap in the file between the first and the second section.</summary>
    public int Gap { get; init; }

    /// <summary>The number of bytes after the last section.</summary>
    public int Overlay { get; init; }

    /// <summary>The number of bytes by which the last section exceeds the file.</summary>
    public int MissingSectionBytes { get; init; }

    public int ChecksumOffset => OptionalHeader + 64;
    public int CertificateTableEntryOffset => OptionalHeader + (Is64Bit ? 112 : 96) + 4 * 8;

    public byte[] ToArray()
    {
        var image = new byte[HeadersSize + 2 * SectionSize + Gap + Overlay];
        Array.Fill(image, (byte)0xAB, HeadersSize, image.Length - HeadersSize);
        Encoding.ASCII.GetBytes("MZ").CopyTo(image, 0);
        WriteUInt32(0x3C, 0x40);
        WriteUInt32(0x40, 0x4550);
        WriteUInt16(0x40 + 4, Is64Bit ? 0x8664 : 0x14C);
        WriteUInt16(0x40 + 6, 2);
        var directories = Is64Bit ? 112 : 96;
        var optionalHeaderSize = OptionalHeaderSize ?? directories + DirectoryCount * 8;
        WriteUInt16(0x40 + 20, optionalHeaderSize);
        WriteUInt16(0x40 + 22, Is64Bit ? 0x2022 : 0x2102); // a library
        WriteUInt16(OptionalHeader, Is64Bit ? 0x20B : 0x10B);
        WriteUInt16(OptionalHeader + 2, 14); // version of the linker
        WriteUInt32(OptionalHeader + 4, SectionSize); // code
        WriteUInt32(OptionalHeader + 8, SectionSize); // data
        WriteUInt32(OptionalHeader + 20, PageSize); // start of the code
        if (!Is64Bit)
        {
            WriteUInt32(OptionalHeader + 24, 2 * PageSize); // start of the data
        }

        WriteUInt32(OptionalHeader + (Is64Bit ? 24 : 28), 0x10000000); // image base
        WriteUInt32(OptionalHeader + 32, PageSize);
        WriteUInt32(OptionalHeader + 36, SectionSize);
        WriteUInt16(OptionalHeader + 40, 6); // version of the operating system
        WriteUInt16(OptionalHeader + 48, 6); // version of the subsystem
        WriteUInt32(OptionalHeader + 56, 3 * PageSize);
        WriteUInt32(OptionalHeader + 60, HeadersSize);
        WriteUInt16(OptionalHeader + 68, 3); // console
        WriteUInt16(OptionalHeader + 70, 0x0540); // relocatable, no execution of data, no exception handlers
        for (var i = 0; i < 4; i++)
        {
            WriteUInt32(OptionalHeader + 72 + i * (Is64Bit ? 8 : 4), i % 2 == 0 ? 0x100000 : PageSize); // stack and heap
        }

        WriteUInt32(OptionalHeader + directories - 4, DirectoryCount);
        var sectionTable = OptionalHeader + optionalHeaderSize;
        WriteSection(0, SectionSize, HeadersSize);
        WriteSection(1, SectionSize + Overlay + MissingSectionBytes, HeadersSize + SectionSize + Gap);
        return image;

        void WriteSection(int index, int size, int offset)
        {
            var header = sectionTable + index * 40;
            Encoding.ASCII.GetBytes($".s{index}").CopyTo(image, header);
            WriteUInt32(header + 8, SectionSize);
            WriteUInt32(header + 12, (index + 1) * PageSize);
            WriteUInt32(header + 16, size);
            WriteUInt32(header + 20, offset);
            WriteUInt32(header + 36, 0x40000040); // readable data
        }

        void WriteUInt16(int offset, int value) => BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(offset), (ushort)value);
        void WriteUInt32(int offset, int value) => BinaryPrimitives.WriteInt32LittleEndian(image.AsSpan(offset), value);
    }
}
