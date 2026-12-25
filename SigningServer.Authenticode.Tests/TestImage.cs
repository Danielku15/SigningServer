using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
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
        WriteUInt16(OptionalHeader, Is64Bit ? 0x20B : 0x10B);
        WriteUInt32(OptionalHeader + 60, HeadersSize);
        WriteUInt32(OptionalHeader + directories - 4, DirectoryCount);
        var sectionTable = OptionalHeader + optionalHeaderSize;
        WriteUInt32(sectionTable + 16, SectionSize);
        WriteUInt32(sectionTable + 20, HeadersSize);
        WriteUInt32(sectionTable + 40 + 16, SectionSize + Overlay + MissingSectionBytes);
        WriteUInt32(sectionTable + 40 + 20, HeadersSize + SectionSize + Gap);
        return image;

        void WriteUInt16(int offset, int value) => BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(offset), (ushort)value);
        void WriteUInt32(int offset, int value) => BinaryPrimitives.WriteInt32LittleEndian(image.AsSpan(offset), value);
    }

    /// <summary>
    /// Creates a stream which can grow.
    /// </summary>
    public static MemoryStream ToStream(params byte[][] parts)
    {
        var stream = new MemoryStream();
        stream.Write(parts.SelectMany(p => p).ToArray());
        return stream;
    }
}
