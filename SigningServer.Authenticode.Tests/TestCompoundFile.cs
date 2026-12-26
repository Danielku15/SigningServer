using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace SigningServer.Authenticode.Tests;

/// <summary>
/// A storage or stream of a compound file, and a simple writer for test files.
/// </summary>
internal sealed record TestCompoundFile(string Name, byte[]? Content = null)
{
    private const uint EndOfChain = 0xFFFFFFFE;
    private const uint NoEntry = 0xFFFFFFFF;

    /// <summary>The class id of Windows Installer packages.</summary>
    public static readonly byte[] PackageClassId = [0x84, 0x10, 0x0C, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];

    public byte[] ClassId { get; init; } = new byte[16];
    public uint State { get; init; }
    public long Created { get; init; }
    public long Modified { get; init; }
    public TestCompoundFile[] Children { get; init; } = [];

    public static TestCompoundFile CreatePackage(params TestCompoundFile[] children) =>
        new("Root Entry") { ClassId = PackageClassId, Children = children };

    /// <summary>
    /// Writes the file with this entry as root storage.
    /// </summary>
    public byte[] ToArray(int sectorSize = 512)
    {
        var entries = new List<(TestCompoundFile Entry, uint Next, uint Child)> { (this, NoEntry, NoEntry) };
        for (var i = 0; i < entries.Count; i++)
        {
            // The children are linked as a list, which is a valid but unbalanced search tree.
            var children = entries[i].Entry.Children.OrderBy(c => c.Name.Length).ThenBy(c => c.Name.ToUpperInvariant(), StringComparer.Ordinal).ToArray();
            var first = (uint)entries.Count;
            entries[i] = entries[i] with { Child = children.Length == 0 ? NoEntry : first };
            entries.AddRange(children.Select((c, n) => (c, n + 1 < children.Length ? first + (uint)n + 1 : NoEntry, NoEntry)));
        }

        List<uint> fat = [], miniFat = [];
        using var data = new MemoryStream();
        using var miniStream = new MemoryStream();
        var starts = entries.Select(e => e.Entry.Content switch
        {
            null => 0u,
            { Length: 0 } => EndOfChain,
            { Length: < 4096 } c => Append(miniStream, miniFat, c, 64),
            var c => Append(data, fat, c, sectorSize)
        }).ToArray();
        starts[0] = Append(data, fat, miniStream.ToArray(), sectorSize);
        var miniFatStart = Append(data, fat, Pad(miniFat.SelectMany(BitConverter.GetBytes).ToArray(), sectorSize, 0xFF), sectorSize);
        var directory = entries.SelectMany((e, id) => Encode(e.Entry, e.Next, e.Child, starts[id], id == 0 ? miniStream.Length : e.Entry.Content?.Length ?? 0, id == 0)).ToArray();
        var directoryStart = Append(data, fat, directory, sectorSize);
        var fatStart = (uint)fat.Count;
        var fatSectors = fat.Count / (sectorSize / 4) + 1;
        fat.AddRange(Enumerable.Repeat(0xFFFFFFFD, fatSectors));

        using var file = new MemoryStream();
        using var writer = new BinaryWriter(file);
        writer.Write([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, .. new byte[16]]);
        writer.Write([0x3E, 0, (byte)(sectorSize == 512 ? 3 : 4), 0, 0xFE, 0xFF, (byte)(sectorSize == 512 ? 9 : 12), 0, 6, 0, .. new byte[6]]);
        writer.Write(sectorSize == 512 ? 0 : (int)(fatStart - directoryStart)); // number of directory sectors, only used in version 4
        writer.Write(fatSectors);
        writer.Write(directoryStart);
        writer.Write(0);
        writer.Write(4096);
        writer.Write(miniFatStart);
        writer.Write((miniFat.Count * 4 + sectorSize - 1) / sectorSize);
        writer.Write(EndOfChain);
        writer.Write(0);
        for (var i = 0; i < 109; i++)
        {
            writer.Write(i < fatSectors ? fatStart + (uint)i : NoEntry);
        }

        writer.Write(new byte[sectorSize - 512]);
        writer.Write(data.ToArray());
        writer.Write(Pad(fat.SelectMany(BitConverter.GetBytes).ToArray(), sectorSize, 0xFF));
        return file.ToArray();
    }

    private static uint Append(MemoryStream target, List<uint> table, byte[] content, int unit)
    {
        if (content.Length == 0)
        {
            return EndOfChain;
        }

        var start = (uint)table.Count;
        target.Write(Pad(content, unit, 0));
        while (table.Count < target.Length / unit - 1)
        {
            table.Add((uint)table.Count + 1);
        }

        table.Add(EndOfChain);
        return start;
    }

    private static byte[] Encode(TestCompoundFile entry, uint next, uint child, uint start, long length, bool isRoot)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        writer.Write(Pad(Encoding.Unicode.GetBytes(entry.Name), 64, 0));
        writer.Write((ushort)(entry.Name.Length * 2 + 2));
        writer.Write([(byte)(isRoot ? 5 : entry.Content == null ? 1 : 2), 1]);
        writer.Write(NoEntry);
        writer.Write(next);
        writer.Write(child);
        writer.Write(entry.ClassId);
        writer.Write(entry.State);
        writer.Write(entry.Created);
        writer.Write(entry.Modified);
        writer.Write(start);
        writer.Write(length);
        return stream.ToArray();
    }

    private static byte[] Pad(byte[] data, int unit, byte value) =>
        [.. data, .. Enumerable.Repeat(value, (unit - data.Length % unit) % unit)];
}
