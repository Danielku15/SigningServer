using System;
using System.Buffers.Binary;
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

    /// <summary>The number of bytes written so far.</summary>
    public long Position => _position;

    /// <summary>
    /// Copies data in front of the first entry.
    /// </summary>
    public void CopyPrefix(ZipReader source)
    {
        using var prefix = source.OpenPrefix();
        Copy(prefix);
    }

    /// <summary>
    /// Copies the entry including its headers and compressed data.
    /// </summary>
    /// <param name="source">The archive containing the entry.</param>
    /// <param name="entry">The entry to copy.</param>
    /// <param name="getAlignment">
    /// Provides the number of bytes to which the start of the data is aligned based on the local extra field.
    /// The entry is copied without modification if not set or for values below 2.
    /// </param>
    public void CopyEntry(ZipReader source, ZipEntry entry, Func<byte[], int>? getAlignment = null)
    {
        var offset = _position;
        var (header, extra, data) = source.OpenLocalRecord(entry);
        using (data)
        {
            var alignment = getAlignment?.Invoke(extra) ?? 0;
            if (alignment > 1)
            {
                extra = ZipAlignment.CreateExtra(extra, _position + header.Length, alignment);
                BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(28), checked((ushort)extra.Length));
            }

            WriteRaw(header);
            WriteRaw(extra);
            Copy(data);
        }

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

        WriteRaw(Encode(writer =>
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
        }));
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
        var directory = EncodeDirectory();
        WriteRaw(directory);
        WriteRaw(EncodeEnd(directoryOffset, directory.Length, comment));
    }

    /// <summary>
    /// Writes data which is not part of an entry.
    /// </summary>
    public void WriteRaw(ReadOnlySpan<byte> data)
    {
        output.Write(data);
        _position += data.Length;
    }

    /// <summary>
    /// Creates the central directory for the entries written so far.
    /// </summary>
    public byte[] EncodeDirectory() => Encode(writer =>
    {
        foreach (var entry in _entries)
        {
            WriteCentralHeader(writer, entry);
        }
    });

    /// <summary>
    /// Creates all records following the central directory.
    /// </summary>
    /// <param name="directoryOffset">The position of the central directory in the file.</param>
    /// <param name="directorySize">The size of the central directory.</param>
    /// <param name="comment">The archive comment.</param>
    /// <param name="maxDirectoryOffset">
    /// The highest position the central directory might get moved to, which influences the format of the records.
    /// </param>
    public byte[] EncodeEnd(long directoryOffset, long directorySize, byte[] comment, long maxDirectoryOffset = 0) => Encode(writer =>
    {
        var isZip64 = _entries.Count >= ushort.MaxValue || directorySize >= uint.MaxValue ||
                      long.Max(directoryOffset, maxDirectoryOffset) >= uint.MaxValue;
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
            writer.Write(directoryOffset + directorySize);
            writer.Write(1u);
        }

        // Verifiers of APK signatures only adjust the ZIP64 offset, so the other one must not contain a real value.
        var count = isZip64 ? ushort.MaxValue : (ushort)_entries.Count;
        writer.Write(ZipReader.EndSignature);
        writer.Write((ushort)0);
        writer.Write((ushort)0);
        writer.Write(count);
        writer.Write(count);
        writer.Write(isZip64 ? uint.MaxValue : (uint)directorySize);
        writer.Write(isZip64 ? uint.MaxValue : (uint)directoryOffset);
        writer.Write((ushort)comment.Length);
        writer.Write(comment);
    });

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

    private static byte[] Encode(Action<BinaryWriter> write)
    {
        using var buffer = new MemoryStream();
        using var writer = new BinaryWriter(buffer);
        write(writer);
        writer.Flush();
        return buffer.ToArray();
    }

    private void Copy(Stream source)
    {
        var buffer = new byte[81920];
        int read;
        while ((read = source.Read(buffer)) > 0)
        {
            WriteRaw(buffer.AsSpan(0, read));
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
