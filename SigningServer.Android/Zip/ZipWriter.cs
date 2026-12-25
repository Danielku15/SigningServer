using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace SigningServer.Android.Zip;

/// <summary>
/// Writes a ZIP archive from unmodified entries of other archives and newly created ones.
/// </summary>
internal sealed class ZipWriter(Stream output)
{
    private readonly List<ZipEntry> _entries = [];
    private long _position;

    /// <summary>
    /// Copies data in front of the first entry.
    /// </summary>
    public void CopyPrefix(ZipReader source)
    {
        using var prefix = source.OpenPrefix();
        Copy(prefix);
    }

    /// <summary>
    /// Copies the entry including its headers and compressed data without modification.
    /// </summary>
    public void CopyEntry(ZipReader source, ZipEntry entry)
    {
        var offset = _position;
        using var record = source.OpenLocalRecord(entry);
        Copy(record);
        _entries.Add(entry with { LocalHeaderOffset = offset });
    }

    /// <summary>
    /// Adds a new compressed file.
    /// </summary>
    /// <param name="name">The full name of the entry.</param>
    /// <param name="content">The uncompressed content.</param>
    /// <param name="date">The modification date in MS-DOS format.</param>
    /// <param name="time">The modification time in MS-DOS format.</param>
    public void AddEntry(string name, byte[] content, ushort date, ushort time)
    {
        using var compressed = new MemoryStream();
        using (var deflate = new DeflateStream(compressed, CompressionLevel.Optimal, true))
        {
            deflate.Write(content);
        }

        var entry = new ZipEntry
        {
            Name = name,
            NameBytes = Encoding.UTF8.GetBytes(name),
            VersionMadeBy = 20,
            VersionNeeded = 20,
            Flags = ZipEntry.Utf8Flag,
            Method = ZipEntry.MethodDeflated,
            Date = date,
            Time = time,
            Crc32 = ComputeCrc32(content),
            CompressedSize = compressed.Length,
            UncompressedSize = content.Length,
            LocalHeaderOffset = _position
        };

        Write(writer =>
        {
            writer.Write(ZipReader.LocalHeaderSignature);
            writer.Write(entry.VersionNeeded);
            writer.Write(entry.Flags);
            writer.Write(entry.Method);
            writer.Write(entry.Time);
            writer.Write(entry.Date);
            writer.Write(entry.Crc32);
            writer.Write((uint)entry.CompressedSize);
            writer.Write((uint)entry.UncompressedSize);
            writer.Write((ushort)entry.NameBytes.Length);
            writer.Write((ushort)0);
            writer.Write(entry.NameBytes);
        });
        compressed.Position = 0;
        Copy(compressed);
        _entries.Add(entry);
    }

    /// <summary>
    /// Completes the archive by writing the central directory.
    /// </summary>
    public void Finish(byte[] comment)
    {
        var directoryOffset = _position;
        Write(writer =>
        {
            foreach (var entry in _entries)
            {
                WriteCentralHeader(writer, entry);
            }
        });
        var directorySize = _position - directoryOffset;
        var zip64Offset = _position;
        var isZip64 = _entries.Count >= ushort.MaxValue || directoryOffset >= uint.MaxValue || directorySize >= uint.MaxValue;

        Write(writer =>
        {
            if (isZip64)
            {
                writer.Write(ZipReader.Zip64EndSignature);
                writer.Write((long)ZipReader.Zip64EndSize - 12);
                writer.Write((ushort)45);
                writer.Write((ushort)45);
                writer.Write(0u);
                writer.Write(0u);
                writer.Write((long)_entries.Count);
                writer.Write((long)_entries.Count);
                writer.Write(directorySize);
                writer.Write(directoryOffset);

                writer.Write(ZipReader.Zip64LocatorSignature);
                writer.Write(0u);
                writer.Write(zip64Offset);
                writer.Write(1u);
            }

            var count = (ushort)int.Min(_entries.Count, ushort.MaxValue);
            writer.Write(ZipReader.EndSignature);
            writer.Write((ushort)0);
            writer.Write((ushort)0);
            writer.Write(count);
            writer.Write(count);
            writer.Write((uint)long.Min(directorySize, uint.MaxValue));
            writer.Write((uint)long.Min(directoryOffset, uint.MaxValue));
            writer.Write((ushort)comment.Length);
            writer.Write(comment);
        });
    }

    private static void WriteCentralHeader(BinaryWriter writer, ZipEntry entry)
    {
        var zip64Values = new List<long>(3);
        var uncompressedSize = Zip64Value(entry.UncompressedSize, zip64Values);
        var compressedSize = Zip64Value(entry.CompressedSize, zip64Values);
        var offset = Zip64Value(entry.LocalHeaderOffset, zip64Values);
        var zip64Length = zip64Values.Count == 0 ? 0 : 4 + 8 * zip64Values.Count;

        writer.Write(ZipReader.CentralHeaderSignature);
        writer.Write(entry.VersionMadeBy);
        writer.Write(zip64Length == 0 ? entry.VersionNeeded : ushort.Max(entry.VersionNeeded, (ushort)45));
        writer.Write(entry.Flags);
        writer.Write(entry.Method);
        writer.Write(entry.Time);
        writer.Write(entry.Date);
        writer.Write(entry.Crc32);
        writer.Write(compressedSize);
        writer.Write(uncompressedSize);
        writer.Write((ushort)entry.NameBytes.Length);
        writer.Write(checked((ushort)(zip64Length + entry.Extra.Length)));
        writer.Write((ushort)entry.Comment.Length);
        writer.Write((ushort)0);
        writer.Write(entry.InternalAttributes);
        writer.Write(entry.ExternalAttributes);
        writer.Write(offset);
        writer.Write(entry.NameBytes);
        if (zip64Length > 0)
        {
            writer.Write(ZipReader.Zip64ExtraId);
            writer.Write((ushort)(zip64Length - 4));
            zip64Values.ForEach(writer.Write);
        }

        writer.Write(entry.Extra);
        writer.Write(entry.Comment);
    }

    private static uint Zip64Value(long value, List<long> zip64Values)
    {
        if (value < uint.MaxValue)
        {
            return (uint)value;
        }

        zip64Values.Add(value);
        return uint.MaxValue;
    }

    private void Write(Action<BinaryWriter> write)
    {
        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer);
        write(writer);
        writer.Flush();
        buffer.Position = 0;
        Copy(buffer);
    }

    private void Copy(Stream source)
    {
        var buffer = new byte[81920];
        int read;
        while ((read = source.Read(buffer)) > 0)
        {
            output.Write(buffer, 0, read);
            _position += read;
        }
    }

    private static uint ComputeCrc32(ReadOnlySpan<byte> data)
    {
        var crc = uint.MaxValue;
        foreach (var b in data)
        {
            crc ^= b;
            for (var i = 0; i < 8; i++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1;
            }
        }

        return ~crc;
    }
}
