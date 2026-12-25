using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.IO.Hashing;
using System.Linq;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SigningServer.Android.Zip;

/// <summary>
/// Gives access to the entries of a ZIP archive including their exact location in the file.
/// This allows copying entries unmodified, which <see cref="ZipArchive"/> does not offer.
/// </summary>
internal sealed class ZipReader : IDisposable
{
    internal const uint LocalHeaderSignature = 0x04034b50;
    internal const uint DataDescriptorSignature = 0x08074b50;
    internal const uint CentralHeaderSignature = 0x02014b50;
    internal const uint EndSignature = 0x06054b50;
    internal const uint Zip64EndSignature = 0x06064b50;
    internal const uint Zip64LocatorSignature = 0x07064b50;
    internal const ushort Zip64ExtraId = 0x0001;
    internal const int LocalHeaderSize = 30;
    internal const int CentralHeaderSize = 46;
    internal const int EndSize = 22;
    internal const int Zip64EndSize = 56;
    internal const int Zip64LocatorSize = 20;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private readonly SafeFileHandle _file;
    private readonly long _length;

    /// <summary>The entries in the order of the central directory.</summary>
    public IReadOnlyList<ZipEntry> Entries { get; }

    /// <summary>The start of the central directory in the file.</summary>
    public long CentralDirectoryOffset { get; private set; }

    /// <summary>The archive comment.</summary>
    public byte[] Comment { get; private set; } = [];

    /// <summary>
    /// Gets the entries matching the filter in the order of their data in the file.
    /// </summary>
    /// <exception cref="InvalidDataException">Entries share the same data, which is used to create ZIP bombs.</exception>
    public IReadOnlyList<ZipEntry> GetEntriesByOffset(Func<ZipEntry, bool> filter)
    {
        var entries = Entries.Where(filter).OrderBy(e => e.LocalHeaderOffset).ToList();
        long previousEnd = 0;
        foreach (var entry in entries)
        {
            if (entry.LocalHeaderOffset < previousEnd)
            {
                throw new InvalidDataException($"ZIP entry '{entry.Name}' overlaps with another entry");
            }

            previousEnd = LocateLocalRecord(entry).End;
        }

        return entries;
    }

    /// <exception cref="InvalidDataException">The file is not a valid ZIP archive.</exception>
    public ZipReader(string path)
    {
        _file = File.OpenHandle(path);
        try
        {
            _length = RandomAccess.GetLength(_file);
            Entries = ReadCentralDirectory();
        }
        catch
        {
            _file.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Opens the uncompressed content of the entry.
    /// Reading fails if the content does not have the size declared in the archive.
    /// </summary>
    /// <param name="entry">The entry to read.</param>
    /// <param name="verifyChecksum">Whether reading also fails on a wrong checksum. Android does not check it, Java does.</param>
    public Stream OpenContent(ZipEntry entry, bool verifyChecksum = false)
    {
        var dataOffset = LocateLocalRecord(entry).DataOffset;
        var raw = new FileSection(_file, dataOffset, entry.CompressedSize);
        Stream content = entry.Method switch
        {
            ZipEntry.MethodStored => raw,
            ZipEntry.MethodDeflated => new DeflateStream(raw, CompressionMode.Decompress),
            _ => throw new InvalidDataException($"Unsupported compression method {entry.Method} for ZIP entry '{entry.Name}'")
        };
        return new CheckedStream(content, entry, verifyChecksum);
    }

    /// <summary>
    /// Reads the whole content into memory.
    /// </summary>
    /// <exception cref="InvalidDataException">The content is damaged or larger than the given size.</exception>
    public byte[] ReadContent(ZipEntry entry, int maxSize = int.MaxValue)
    {
        if (entry.UncompressedSize > maxSize)
        {
            throw new InvalidDataException($"ZIP entry '{entry.Name}' is too large");
        }

        using var content = OpenContent(entry);
        using var memory = new MemoryStream();
        content.CopyTo(memory);
        return memory.ToArray();
    }

    /// <summary>
    /// Gets the parts of the entry as they are in the file. The data includes the data descriptor.
    /// </summary>
    public (byte[] Header, byte[] Extra, Stream Data) OpenLocalRecord(ZipEntry entry)
    {
        var (header, extra, dataOffset, end) = LocateLocalRecord(entry);
        return (header, extra, new FileSection(_file, dataOffset, end - dataOffset));
    }

    /// <summary>
    /// Reads a part of the file in front of the central directory.
    /// </summary>
    /// <returns>The data, or null if the range is outside of the file.</returns>
    public byte[]? TryReadBeforeCentralDirectory(long distance, int count) =>
        distance < count || distance > CentralDirectoryOffset ? null : ReadExactly(CentralDirectoryOffset - distance, count);

    /// <summary>
    /// Opens the data in front of the first entry, e.g. the launcher script of an executable JAR. It is empty if the
    /// data consists of entries not listed in the archive, as some readers would treat them as part of it.
    /// </summary>
    public Stream OpenPrefix()
    {
        var length = Entries.Count == 0 ? 0 : Entries.Min(e => e.LocalHeaderOffset);
        var isHiddenEntry = length >= 4 && UInt32(ReadExactly(0, 4), 0) == LocalHeaderSignature;
        return new FileSection(_file, 0, isHiddenEntry ? 0 : length);
    }

    public void Dispose() => _file.Dispose();

    private (byte[] Header, byte[] Extra, long DataOffset, long End) LocateLocalRecord(ZipEntry entry)
    {
        var header = ReadExactly(entry.LocalHeaderOffset, LocalHeaderSize + entry.NameBytes.Length);
        if (UInt32(header, 0) != LocalHeaderSignature)
        {
            throw new InvalidDataException($"Local file header of ZIP entry '{entry.Name}' not found");
        }

        if (UInt16(header, 26) != entry.NameBytes.Length || !header.AsSpan(LocalHeaderSize).SequenceEqual(entry.NameBytes))
        {
            throw new InvalidDataException($"Local file header of ZIP entry '{entry.Name}' has a different name");
        }

        var usesDescriptor = (UInt16(header, 6) & ZipEntry.DataDescriptorFlag) != 0;
        if (usesDescriptor != ((entry.Flags & ZipEntry.DataDescriptorFlag) != 0) || UInt16(header, 8) != entry.Method)
        {
            throw new InvalidDataException($"Local file header of ZIP entry '{entry.Name}' does not match the central directory");
        }

        var extraOffset = entry.LocalHeaderOffset + header.Length;
        var extraLength = UInt16(header, 28);
        var extra = ReadExactly(extraOffset, extraLength);
        if (!usesDescriptor)
        {
            EnsureLocalHeaderMatches(entry, header, extra);
        }

        var dataOffset = extraOffset + extraLength;
        if (entry.CompressedSize > CentralDirectoryOffset - dataOffset)
        {
            throw new InvalidDataException($"ZIP entry '{entry.Name}' overlaps with the central directory");
        }

        var end = dataOffset + entry.CompressedSize;
        if (usesDescriptor)
        {
            var hasSignature = end + 4 <= CentralDirectoryOffset && UInt32(ReadExactly(end, 4), 0) == DataDescriptorSignature;
            var isZip64 = FindExtra(extra, Zip64ExtraId) != null || long.Max(entry.CompressedSize, entry.UncompressedSize) > uint.MaxValue;
            end += (hasSignature ? 4 : 0) + (isZip64 ? 20 : 12);
            if (end > CentralDirectoryOffset)
            {
                throw new InvalidDataException($"ZIP entry '{entry.Name}' overlaps with the central directory");
            }
        }

        return (header, extra, dataOffset, end);
    }

    /// <summary>
    /// Ensures that readers relying on the local header get the same content as the ones using the central directory.
    /// </summary>
    private static void EnsureLocalHeaderMatches(ZipEntry entry, byte[] header, byte[] extra)
    {
        long compressedSize = UInt32(header, 18), uncompressedSize = UInt32(header, 22);
        if (FindExtra(extra, Zip64ExtraId) is { } zip64)
        {
            var values = extra.AsSpan(zip64.Offset + 4, zip64.Length - 4);
            uncompressedSize = ResolveZip64(uncompressedSize, ref values, entry.Name);
            compressedSize = ResolveZip64(compressedSize, ref values, entry.Name);
        }

        if (UInt32(header, 14) != entry.Crc32 || compressedSize != entry.CompressedSize || uncompressedSize != entry.UncompressedSize)
        {
            throw new InvalidDataException($"Local file header of ZIP entry '{entry.Name}' does not match the central directory");
        }
    }

    private List<ZipEntry> ReadCentralDirectory()
    {
        var endOffset = FindEndOfCentralDirectory(out var end);
        long count = UInt16(end, 10);
        long size = UInt32(end, 12);
        long declaredOffset = UInt32(end, 16);
        Comment = end[EndSize..];

        var directoryEnd = endOffset;
        var locatorOffset = endOffset - Zip64LocatorSize;
        if (locatorOffset >= Zip64EndSize && ReadExactly(locatorOffset, Zip64LocatorSize) is var locator &&
            UInt32(locator, 0) == Zip64LocatorSignature)
        {
            directoryEnd = FindZip64End(Int64(locator, 8), locatorOffset - Zip64EndSize, out var zip64End);
            count = Int64(zip64End, 32);
            size = Int64(zip64End, 40);
            declaredOffset = Int64(zip64End, 48);
        }

        if (size > directoryEnd || size > int.MaxValue || count > size / CentralHeaderSize)
        {
            throw new InvalidDataException("The ZIP central directory exceeds the file");
        }

        // Data in front of the archive might not be reflected in the offsets. The directory is therefore
        // searched relative to its end first, and all offsets are shifted by the difference.
        long shift = 0;
        CentralDirectoryOffset = declaredOffset;
        if (directoryEnd - size >= declaredOffset &&
            (count == 0 || IsCentralHeader(directoryEnd - size)))
        {
            CentralDirectoryOffset = directoryEnd - size;
            shift = CentralDirectoryOffset - declaredOffset;
        }

        if (CentralDirectoryOffset > directoryEnd - size)
        {
            throw new InvalidDataException("The ZIP central directory exceeds the file");
        }

        var directory = ReadExactly(CentralDirectoryOffset, (int)size);
        var entries = new List<ZipEntry>((int)count);
        var names = new HashSet<string>(StringComparer.Ordinal);
        var position = 0;
        for (long i = 0; i < count; i++)
        {
            var entry = ReadCentralHeader(directory, ref position, shift);
            if (!names.Add(entry.Name))
            {
                throw new InvalidDataException($"Duplicate ZIP entry '{entry.Name}'");
            }

            entries.Add(entry);
        }

        if (position != directory.Length)
        {
            throw new InvalidDataException("The ZIP central directory contains more entries than declared");
        }

        return entries;
    }

    private bool IsCentralHeader(long offset) =>
        offset + 4 <= _length && UInt32(ReadExactly(offset, 4), 0) == CentralHeaderSignature;

    private long FindEndOfCentralDirectory(out byte[] end)
    {
        var tailLength = (int)long.Min(_length, EndSize + ushort.MaxValue);
        var tail = ReadExactly(_length - tailLength, tailLength);
        for (var i = tailLength - EndSize; i >= 0; i--)
        {
            if (UInt32(tail, i) == EndSignature && UInt16(tail, i + 20) == tailLength - i - EndSize)
            {
                end = tail[i..];
                return _length - tailLength + i;
            }
        }

        throw new InvalidDataException("The file is not a ZIP archive");
    }

    private long FindZip64End(long declaredOffset, long expectedOffset, out byte[] end)
    {
        foreach (var offset in new[] { expectedOffset, declaredOffset })
        {
            if (offset >= 0 && offset <= expectedOffset)
            {
                end = ReadExactly(offset, Zip64EndSize);
                if (UInt32(end, 0) == Zip64EndSignature)
                {
                    return offset;
                }
            }
        }

        throw new InvalidDataException("The ZIP64 end of central directory was not found");
    }

    private static ZipEntry ReadCentralHeader(byte[] directory, ref int position, long shift)
    {
        var header = directory.AsSpan(position);
        if (header.Length < CentralHeaderSize || UInt32(header, 0) != CentralHeaderSignature)
        {
            throw new InvalidDataException("Malformed ZIP central directory");
        }

        int nameLength = UInt16(header, 28), extraLength = UInt16(header, 30), commentLength = UInt16(header, 32);
        var recordLength = CentralHeaderSize + nameLength + extraLength + commentLength;
        if (header.Length < recordLength)
        {
            throw new InvalidDataException("Malformed ZIP central directory");
        }

        position += recordLength;
        var nameBytes = header.Slice(CentralHeaderSize, nameLength).ToArray();
        string name;
        try
        {
            name = StrictUtf8.GetString(nameBytes);
        }
        catch (DecoderFallbackException e)
        {
            throw new InvalidDataException("A ZIP entry name is not valid UTF-8", e);
        }

        var flags = UInt16(header, 8);
        if ((flags & 1) != 0)
        {
            throw new InvalidDataException($"ZIP entry '{name}' is encrypted");
        }

        long compressedSize = UInt32(header, 20), uncompressedSize = UInt32(header, 24), offset = UInt32(header, 42);
        var extra = header.Slice(CentralHeaderSize + nameLength, extraLength).ToArray();
        if (FindExtra(extra, Zip64ExtraId) is { } zip64)
        {
            var values = extra.AsSpan(zip64.Offset + 4, zip64.Length - 4);
            uncompressedSize = ResolveZip64(uncompressedSize, ref values, name);
            compressedSize = ResolveZip64(compressedSize, ref values, name);
            offset = ResolveZip64(offset, ref values, name);
            extra = [..extra[..zip64.Offset], ..extra[(zip64.Offset + zip64.Length)..]];
        }

        return new ZipEntry
        {
            Name = name,
            NameBytes = nameBytes,
            VersionMadeBy = UInt16(header, 4),
            VersionNeeded = UInt16(header, 6),
            Flags = flags,
            Method = UInt16(header, 10),
            Time = UInt16(header, 12),
            Date = UInt16(header, 14),
            Crc32 = UInt32(header, 16),
            CompressedSize = compressedSize,
            UncompressedSize = uncompressedSize,
            InternalAttributes = UInt16(header, 36),
            ExternalAttributes = UInt32(header, 38),
            LocalHeaderOffset = offset <= long.MaxValue - shift ? offset + shift : long.MaxValue,
            Extra = extra,
            Comment = header.Slice(CentralHeaderSize + nameLength + extraLength, commentLength).ToArray()
        };
    }

    private static long ResolveZip64(long value, ref Span<byte> values, string name)
    {
        if (value != uint.MaxValue)
        {
            return value;
        }

        if (values.Length < 8 || BinaryPrimitives.ReadInt64LittleEndian(values) is var resolved && resolved < 0)
        {
            throw new InvalidDataException($"Malformed ZIP64 information for ZIP entry '{name}'");
        }

        values = values[8..];
        return resolved;
    }

    internal static (int Offset, int Length)? FindExtra(ReadOnlySpan<byte> extra, ushort id)
    {
        var offset = 0;
        while (offset + 4 <= extra.Length)
        {
            var length = 4 + UInt16(extra, offset + 2);
            if (offset + length > extra.Length)
            {
                return null;
            }

            if (UInt16(extra, offset) == id)
            {
                return (offset, length);
            }

            offset += length;
        }

        return null;
    }

    private byte[] ReadExactly(long offset, int count)
    {
        if (offset < 0 || count > _length - offset)
        {
            throw new InvalidDataException("The ZIP archive is truncated or malformed");
        }

        var buffer = new byte[count];
        using var section = new FileSection(_file, offset, count);
        section.ReadExactly(buffer);
        return buffer;
    }

    private static ushort UInt16(ReadOnlySpan<byte> data, int offset) => BinaryPrimitives.ReadUInt16LittleEndian(data[offset..]);
    private static uint UInt32(ReadOnlySpan<byte> data, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(data[offset..]);

    private static long Int64(ReadOnlySpan<byte> data, int offset)
    {
        var value = BinaryPrimitives.ReadInt64LittleEndian(data[offset..]);
        return value >= 0 ? value : throw new InvalidDataException("Malformed ZIP64 end of central directory");
    }

    private abstract class ReadOnlyStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class FileSection(SafeFileHandle file, long offset, long length) : ReadOnlyStream
    {
        private long _remaining = length;

        public override int Read(Span<byte> buffer)
        {
            var read = RandomAccess.Read(file, buffer[..(int)long.Min(buffer.Length, _remaining)], offset);
            offset += read;
            _remaining -= read;
            return read;
        }
    }

    private sealed class CheckedStream(Stream content, ZipEntry entry, bool verifyChecksum) : ReadOnlyStream
    {
        private readonly Crc32? _checksum = verifyChecksum ? new Crc32() : null;
        private long _remaining = entry.UncompressedSize;

        public override int Read(Span<byte> buffer)
        {
            var read = content.Read(buffer);
            _checksum?.Append(buffer[..read]);
            _remaining -= read;
            var isAtEnd = read == 0 && buffer.Length > 0;
            if (_remaining < 0 || isAtEnd && _remaining > 0)
            {
                throw new InvalidDataException($"The content of ZIP entry '{entry.Name}' does not have the declared size");
            }

            if (isAtEnd && _checksum != null && _checksum.GetCurrentHashAsUInt32() != entry.Crc32)
            {
                throw new InvalidDataException($"The content of ZIP entry '{entry.Name}' does not have the declared checksum");
            }

            return read;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                content.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
