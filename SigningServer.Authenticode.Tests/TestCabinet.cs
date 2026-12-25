using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace SigningServer.Authenticode.Tests;

/// <summary>
/// Builds cabinets with two folders. Each folder has one uncompressed file, the second one in two data blocks.
/// </summary>
internal sealed class TestCabinet
{
    private const int FixedHeaderSize = 36;

    /// <summary>The reserved area of the header, or null for a header without the fields for reserved areas.</summary>
    public byte[]? Reserve { get; init; }

    public byte[] FolderReserve { get; init; } = [];
    public byte DataReserveSize { get; init; }

    /// <summary>The names of the next cabinet and its disk.</summary>
    public string? NextCabinet { get; init; }

    /// <summary>The number of bytes between the file entries and the data.</summary>
    public int Gap { get; init; }

    public string FileName { get; init; } = "a.txt";
    public ushort CabinetIndex { get; init; }

    /// <summary>The position of the folder entries.</summary>
    public int FoldersOffset => FixedHeaderSize + (Reserve == null ? 0 : 4 + Reserve.Length) + (NextCabinet == null ? 0 : NextCabinet.Length + 6);

    public int FolderEntrySize => 8 + FolderReserve.Length;

    public byte[] ToArray()
    {
        var blocks = new[] { new[] { CreateBlock(300) }, [CreateBlock(1000), CreateBlock(20)] };
        var files = new[] { FileName, "b.bin" }.Select((name, folder) => CreateFileEntry(name, folder)).SelectMany(f => f).ToArray();
        var filesOffset = FoldersOffset + 2 * FolderEntrySize;
        var dataOffset = filesOffset + files.Length + Gap;
        var size = dataOffset + blocks.Sum(folder => folder.Sum(block => block.Length));

        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.ASCII);
        writer.Write("MSCF"u8);
        writer.Write(0);
        writer.Write(size);
        writer.Write(0);
        writer.Write(filesOffset);
        writer.Write(0);
        writer.Write([(byte)3, (byte)1]);
        writer.Write((ushort)2);
        writer.Write((ushort)2);
        writer.Write((ushort)((NextCabinet == null ? 0 : 2) | (Reserve == null ? 0 : 4)));
        writer.Write((ushort)0x1234);
        writer.Write(CabinetIndex);
        if (Reserve != null)
        {
            writer.Write((ushort)Reserve.Length);
            writer.Write([(byte)FolderReserve.Length, DataReserveSize]);
            writer.Write(Reserve);
        }

        if (NextCabinet != null)
        {
            writer.Write(Encoding.ASCII.GetBytes(NextCabinet + "\0Disk\0"));
        }

        var position = dataOffset;
        foreach (var folder in blocks)
        {
            writer.Write(position);
            writer.Write((ushort)folder.Length);
            writer.Write((ushort)0);
            writer.Write(FolderReserve);
            position += folder.Sum(block => block.Length);
        }

        writer.Write(files);
        writer.Write(new byte[Gap]);
        writer.Write(blocks.SelectMany(folder => folder).SelectMany(block => block).ToArray());
        return stream.ToArray();
    }

    private static IEnumerable<byte> CreateFileEntry(string name, int folder) =>
        [.. new byte[8], (byte)folder, 0, .. new byte[6], .. Encoding.ASCII.GetBytes(name), 0];

    private byte[] CreateBlock(int size) =>
    [
        .. new byte[4], .. BitConverter.GetBytes((ushort)size), .. BitConverter.GetBytes((ushort)size),
        .. new byte[DataReserveSize], .. Enumerable.Range(0, size).Select(i => (byte)i)
    ];
}
