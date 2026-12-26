using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.IO.Hashing;
using System.Linq;
using System.Text;

namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// The zip archive of a package. Files can be added and removed, all others keep their exact bytes.
/// </summary>
/// <remarks>
/// The order of <see cref="Files"/> is the order in the archive. Unused space between the files is dropped.
/// Nothing is written before <see cref="Save"/>.
/// </remarks>
internal sealed class PackageArchive
{
    private const uint LocalHeaderSignature = 0x04034B50;
    private const uint DescriptorSignature = 0x08074B50;
    private const uint CentralHeaderSignature = 0x02014B50;
    private const uint EndSignature = 0x06054B50;
    private const uint Zip64EndSignature = 0x06064B50;
    private const uint Zip64LocatorSignature = 0x07064B50;
    private const int LocalHeaderSize = 30;
    private const int EndSize = 22;
    private const int Zip64LocatorSize = 20;
    private const int Zip64EndSize = 56;
    private const ushort DeflateVersion = 20;
    private const ushort Zip64Version = 45;
    private const ushort EncryptedFlag = 1 << 0;
    private const ushort DescriptorFlag = 1 << 3;
    private const int BufferSize = 81920;

    private readonly Stream _file;
    private readonly long _originalDirectoryOffset;
    private readonly List<PackageFile> _files;

    private PackageArchive(Stream file, long directoryOffset, List<PackageFile> files)
    {
        _file = file;
        _originalDirectoryOffset = directoryOffset;
        _files = files;
    }

    public IReadOnlyList<PackageFile> Files => _files;

    /// <summary>
    /// Whether the file ends with exactly the directory which <see cref="Save"/> would write.
    /// </summary>
    public bool HasNormalizedDirectory
    {
        get
        {
            var directory = EncodeDirectory();
            if (_originalDirectoryOffset + directory.Length != _file.Length)
            {
                return false;
            }

            var actual = new byte[directory.Length];
            _file.Position = _originalDirectoryOffset;
            _file.ReadExactly(actual);
            return actual.AsSpan().SequenceEqual(directory);
        }
    }

    public PackageFile? Find(string name) => _files.Find(f => f.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    public void Remove(string name) => _files.RemoveAll(f => f.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Adds a compressed file at the end.
    /// </summary>
    public void Add(string name, byte[] content)
    {
        using var compressed = new MemoryStream();
        using (var deflate = new DeflateStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(content);
        }

        Add(name, PackagePart.FromBytes(compressed.ToArray()), PackageFile.Deflated, content.Length, Crc32.HashToUInt32(content));
    }

    /// <summary>
    /// Adds an uncompressed file. The content is read when the archive is saved.
    /// </summary>
    /// <param name="name">The name of the file.</param>
    /// <param name="content">The content.</param>
    /// <param name="index">The position in the archive.</param>
    public PackageFile InsertStored(int index, string name, Stream content)
    {
        var part = new PackagePart(content, 0, content.Length);
        var checksum = new Crc32();
        part.Read(checksum.Append);
        return Add(name, part, PackageFile.Stored, content.Length, checksum.GetCurrentHashAsUInt32(), index);
    }

    /// <summary>
    /// Gets the position of the content of a file in the saved archive.
    /// </summary>
    public long GetDataOffset(PackageFile file) =>
        _files.TakeWhile(f => f != file).Sum(f => f.RecordLength) + file.Record[0].Length;

    /// <summary>
    /// Passes everything in front of the central directory to the target.
    /// </summary>
    public void ReadRecords(Action<ReadOnlySpan<byte>> target)
    {
        foreach (var part in _files.SelectMany(f => f.Record))
        {
            part.Read(target);
        }
    }

    /// <summary>
    /// Encodes the central directory and all records after it.
    /// </summary>
    public byte[] EncodeDirectory()
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.UTF8);
        long offset = 0;
        foreach (var file in _files)
        {
            file.WriteCentralHeader(writer, offset);
            offset += file.RecordLength;
        }

        var directorySize = stream.Length;
        writer.Write(Zip64EndSignature);
        writer.Write(Zip64EndSize - 12L);
        writer.Write(Zip64Version);
        writer.Write(Zip64Version);
        writer.Write(0L); // disks
        writer.Write((long)_files.Count);
        writer.Write((long)_files.Count);
        writer.Write(directorySize);
        writer.Write(offset);

        writer.Write(Zip64LocatorSignature);
        writer.Write(0); // disk
        writer.Write(offset + directorySize);
        writer.Write(1); // number of disks

        // The end record always refers to the ZIP64 record.
        writer.Write(EndSignature);
        writer.Write(0); // disks
        writer.Write(uint.MaxValue); // both numbers of files
        writer.Write(uint.MaxValue);
        writer.Write(uint.MaxValue);
        writer.Write((ushort)0); // comment
        return stream.ToArray();
    }

    /// <summary>
    /// Writes the changed archive to the file from which it was read. Files in front of the first change are not written again.
    /// </summary>
    public void Save()
    {
        long position = 0;
        var unchanged = 0;
        while (unchanged < _files.Count && _files[unchanged].Record[0] is var part && part.Source == _file && part.Start == position)
        {
            position += _files[unchanged++].RecordLength;
        }

        using var temporary = new FileStream(Path.GetTempFileName(), FileMode.Open, FileAccess.ReadWrite, FileShare.None,
            BufferSize, FileOptions.DeleteOnClose);
        foreach (var changed in _files.Skip(unchanged).SelectMany(f => f.Record))
        {
            changed.Read(temporary.Write);
        }

        temporary.Write(EncodeDirectory());
        temporary.Position = 0;
        _file.Position = position;
        temporary.CopyTo(_file);
        _file.SetLength(_file.Position);
    }

    private PackageFile Add(string name, PackagePart data, ushort method, long length, uint checksum, int? index = null)
    {
        // Sizes of more than 4 GB do not fit into the header, so they are written behind the data.
        var hasDescriptor = length > uint.MaxValue || data.Length > uint.MaxValue;
        var nameBytes = Encoding.UTF8.GetBytes(name);
        var file = new PackageFile
        {
            Name = name,
            VersionMadeBy = Zip64Version,
            VersionNeeded = hasDescriptor ? Zip64Version : DeflateVersion,
            Flags = hasDescriptor ? DescriptorFlag : (ushort)0,
            Method = method,
            Time = GetCurrentTime(),
            Checksum = checksum,
            Length = length,
            Data = data,
            Record = []
        };

        using var header = new MemoryStream();
        using var writer = new BinaryWriter(header, Encoding.UTF8);
        writer.Write(LocalHeaderSignature);
        writer.Write(file.VersionNeeded);
        writer.Write(file.Flags);
        writer.Write(file.Method);
        writer.Write(file.Time);
        writer.Write(hasDescriptor ? 0 : checksum);
        writer.Write(hasDescriptor ? 0 : (uint)data.Length);
        writer.Write(hasDescriptor ? 0 : (uint)length);
        writer.Write((ushort)nameBytes.Length);
        writer.Write((ushort)0); // extra field
        writer.Write(nameBytes);
        List<PackagePart> record = [PackagePart.FromBytes(header.ToArray()), data];
        if (hasDescriptor)
        {
            header.SetLength(0);
            writer.Write(DescriptorSignature);
            writer.Write(checksum);
            writer.Write(data.Length);
            writer.Write(length);
            record.Add(PackagePart.FromBytes(header.ToArray()));
        }

        file = file with { Record = record };
        _files.Insert(index ?? _files.Count, file);
        return file;
    }

    private static uint GetCurrentTime()
    {
        var now = DateTime.Now;
        return (uint)((now.Year - 1980) << 25 | now.Month << 21 | now.Day << 16 | now.Hour << 11 | now.Minute << 5 | now.Second / 2);
    }

    #region Reading

    /// <exception cref="InvalidDataException">The file is not a package or is damaged.</exception>
    public static PackageArchive Read(Stream file)
    {
        using var reader = new BinaryReader(file, Encoding.UTF8, leaveOpen: true);
        try
        {
            var (count, directoryOffset) = ReadEnd(reader);
            file.Position = directoryOffset;
            var headers = new List<(PackageFile Header, long Offset)>();
            for (long i = 0; i < count; i++)
            {
                headers.Add(ReadCentralHeader(reader));
            }

            headers = headers.OrderBy(h => h.Offset).ToList();
            var files = headers.Select((h, i) =>
                ReadRecord(reader, h.Header, h.Offset, i + 1 < headers.Count ? headers[i + 1].Offset : directoryOffset)).ToList();
            return new PackageArchive(file, directoryOffset, files);
        }
        catch (EndOfStreamException e)
        {
            throw new InvalidDataException("The package is incomplete", e);
        }
    }

    private static (long Count, long DirectoryOffset) ReadEnd(BinaryReader reader)
    {
        var file = reader.BaseStream;
        var tail = new byte[(int)Math.Min(file.Length, Zip64LocatorSize + EndSize + ushort.MaxValue)];
        file.Position = file.Length - tail.Length;
        file.ReadExactly(tail);
        var end = tail.AsSpan().LastIndexOf(BitConverter.GetBytes(EndSignature));
        if (end < 0 || end + EndSize > tail.Length)
        {
            throw new InvalidDataException("The file is not a package");
        }

        if (end < Zip64LocatorSize || BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(end - Zip64LocatorSize)) != Zip64LocatorSignature)
        {
            return (BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(end + 10)), BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(end + 16)));
        }

        file.Position = ReadOffset(tail.AsSpan(end - Zip64LocatorSize + 8), file.Length);
        if (reader.ReadUInt32() != Zip64EndSignature)
        {
            throw new InvalidDataException("The directory of the package is damaged");
        }

        file.Position += 28;
        var count = reader.ReadInt64();
        file.Position += 8;
        return (count, ReadOffset(reader.ReadBytes(8), file.Length));

        static long ReadOffset(ReadOnlySpan<byte> bytes, long limit) => BinaryPrimitives.ReadInt64LittleEndian(bytes) is var offset && offset >= 0 && offset < limit
            ? offset
            : throw new InvalidDataException("The directory of the package is damaged");
    }

    private static (PackageFile Header, long Offset) ReadCentralHeader(BinaryReader reader)
    {
        if (reader.ReadUInt32() != CentralHeaderSignature)
        {
            throw new InvalidDataException("The directory of the package is damaged");
        }

        var (madeBy, needed, flags, method) = (reader.ReadUInt16(), reader.ReadUInt16(), reader.ReadUInt16(), reader.ReadUInt16());
        var (time, checksum) = (reader.ReadUInt32(), reader.ReadUInt32());
        long compressedLength = reader.ReadUInt32();
        long length = reader.ReadUInt32();
        var (nameLength, extraLength, commentLength) = (reader.ReadUInt16(), reader.ReadUInt16(), reader.ReadUInt16());
        reader.ReadBytes(8);
        long offset = reader.ReadUInt32();
        var name = Encoding.UTF8.GetString(reader.ReadBytes(nameLength));
        var extra = reader.ReadBytes(extraLength).AsSpan();
        reader.ReadBytes(commentLength);
        if ((flags & EncryptedFlag) != 0 || method is not (PackageFile.Stored or PackageFile.Deflated))
        {
            throw new InvalidDataException($"The file '{name}' in the package is encrypted or has an unknown compression");
        }

        while (extra.Length >= 4)
        {
            var size = Math.Min(BinaryPrimitives.ReadUInt16LittleEndian(extra[2..]), extra.Length - 4);
            if (BinaryPrimitives.ReadUInt16LittleEndian(extra) == 1)
            {
                var values = extra.Slice(4, size);
                ReadLargeValue(ref length, ref values);
                ReadLargeValue(ref compressedLength, ref values);
                ReadLargeValue(ref offset, ref values);
            }

            extra = extra[(4 + size)..];
        }

        if (offset < 0)
        {
            throw new InvalidDataException("The directory of the package is damaged");
        }

        return (new PackageFile
        {
            Name = name,
            VersionMadeBy = madeBy,
            VersionNeeded = needed,
            Flags = flags,
            Method = method,
            Time = time,
            Checksum = checksum,
            Length = length,
            Data = new PackagePart(reader.BaseStream, 0, compressedLength),
            Record = []
        }, offset);

        static void ReadLargeValue(ref long value, ref Span<byte> values)
        {
            if (value == uint.MaxValue && values.Length >= sizeof(long))
            {
                value = BinaryPrimitives.ReadInt64LittleEndian(values);
                values = values[sizeof(long)..];
            }
        }
    }

    /// <summary>
    /// Finds the data of a file, which has to be in front of the given end.
    /// </summary>
    private static PackageFile ReadRecord(BinaryReader reader, PackageFile header, long offset, long end)
    {
        var file = reader.BaseStream;
        file.Position = offset;
        if (reader.ReadUInt32() != LocalHeaderSignature)
        {
            throw new InvalidDataException($"The file '{header.Name}' in the package is damaged");
        }

        file.Position = offset + 26;
        var dataOffset = offset + LocalHeaderSize + reader.ReadUInt16() + reader.ReadUInt16();
        file.Position = dataOffset + header.Data.Length;
        if (header.Data.Length < 0 || !TryReadDescriptor(reader, header) || file.Position > end)
        {
            throw new InvalidDataException($"The file '{header.Name}' in the package is damaged");
        }

        return header with
        {
            Data = new PackagePart(file, dataOffset, header.Data.Length),
            Record = [new PackagePart(file, offset, file.Position - offset)]
        };
    }

    /// <summary>
    /// Reads the sizes behind the data. Windows expects 8 bytes for each if the version of the file is 4.5, otherwise 4.
    /// </summary>
    private static bool TryReadDescriptor(BinaryReader reader, PackageFile header) =>
        (header.Flags & DescriptorFlag) == 0 ||
        reader.ReadUInt32() == DescriptorSignature && reader.ReadUInt32() == header.Checksum &&
        (header.VersionNeeded >= Zip64Version
            ? reader.ReadInt64() == header.Data.Length && reader.ReadInt64() == header.Length
            : reader.ReadUInt32() == header.Data.Length && reader.ReadUInt32() == header.Length);

    #endregion
}
