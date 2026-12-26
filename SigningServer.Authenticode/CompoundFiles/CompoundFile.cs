using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using SigningServer.Authenticode.Formats;

namespace SigningServer.Authenticode.CompoundFiles;

/// <summary>
/// A compound file ([MS-CFB]): a file with a tree of storages and streams.
/// </summary>
/// <remarks>
/// Only streams of the root storage can be changed. Nothing is written to the file before <see cref="Save"/>.
/// </remarks>
internal sealed class CompoundFile
{
    internal const int HeaderSize = 512;
    internal const int HeaderDifatOffset = 76;
    internal const int HeaderDifatCount = 109;
    internal const int MiniSectorSize = 64;
    internal const int MiniStreamCutoff = 4096;

    private const int BufferSize = 81920;

    internal static ReadOnlySpan<byte> Signature => [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

    private readonly Stream _file;
    private readonly int _sectorSize;
    private readonly SectorTable _fat = new();
    private readonly SectorTable _miniFat = new();
    private readonly List<uint> _miniStreamSectors;
    private readonly List<CompoundFileEntry> _entries = [];
    private readonly Dictionary<uint, List<CompoundFileEntry>> _children = [];

    private CompoundFile(Stream file)
    {
        _file = file;
        if (file.Length < HeaderSize)
        {
            throw new InvalidDataException("The file is not a compound file");
        }

        var header = new byte[HeaderSize];
        file.Position = 0;
        file.ReadExactly(header);
        if (!header.AsSpan().StartsWith(Signature))
        {
            throw new InvalidDataException("The file is not a compound file");
        }

        _sectorSize = (ReadUInt16(26), ReadUInt16(30)) switch
        {
            (3, 9) => 512,
            (4, 12) => 4096,
            _ => throw new InvalidDataException("The version of the compound file is not supported")
        };
        if (ReadUInt16(32) != 6 || ReadUInt32(56) != MiniStreamCutoff)
        {
            throw new InvalidDataException("The compound file has an unknown structure");
        }

        ReadFat(header);
        ReadDirectory(ReadUInt32(48));
        if (ReadUInt32(64) != 0)
        {
            foreach (var sector in _fat.GetChain(ReadUInt32(60)))
            {
                _miniFat.AddEncoded(ReadSector(sector));
            }
        }

        _miniStreamSectors = Root.Length == 0 ? [] : _fat.GetChain(Root.StartSector).ToList();
        HasConsistentHeader = ReadUInt32(40) == (_sectorSize == HeaderSize ? 0 : _entries.Count * CompoundFileEntry.EncodedSize / _sectorSize) &&
                              ReadUInt32(44) == _fat.Count * sizeof(uint) / _sectorSize &&
                              file.ReadBytes(HeaderSize, _sectorSize - HeaderSize).All(unused => unused == 0);

        ushort ReadUInt16(int offset) => BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(offset));
        uint ReadUInt32(int offset) => BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(offset));
    }

    /// <summary>The root storage.</summary>
    public CompoundFileEntry Root => _entries[0];

    /// <summary>Whether the numbers of sectors in the header are right and its unused part is empty.</summary>
    public bool HasConsistentHeader { get; }

    /// <summary>Whether the file ends exactly with its last sector.</summary>
    public bool HasExactLength => _file.Length == (_fat.UsedCount + 1L) * _sectorSize;

    internal int SectorSize => _sectorSize;
    internal IReadOnlyList<CompoundFileEntry> Entries => _entries;

    /// <summary>
    /// Reads the structure of the file. The content of the streams is only read when it is needed.
    /// </summary>
    /// <exception cref="InvalidDataException">The file is not a compound file or is damaged.</exception>
    public static CompoundFile Read(Stream file) => new(file);

    /// <summary>
    /// Gets the storages and streams of a storage.
    /// </summary>
    public IReadOnlyList<CompoundFileEntry> GetChildren(CompoundFileEntry storage) => _children[storage.Id];

    /// <summary>
    /// Finds a stream of the root storage.
    /// </summary>
    public CompoundFileEntry? FindStream(string name) => _children[Root.Id].Find(e => e.IsStream && e.Name == name);

    /// <summary>
    /// Adds a stream to the root storage or replaces it.
    /// </summary>
    public void SetStream(string name, byte[] content)
    {
        RemoveStream(name);
        var id = _entries.FindIndex(e => e.IsFree);
        if (id < 0)
        {
            id = _entries.Count;
            _entries.Add(CompoundFileEntry.CreateFree((uint)id));
        }

        var stream = _entries[id] = CompoundFileEntry.CreateStream((uint)id, name, content);

        // The existing entries keep their order. It depends on case conversions which .NET does not do in the same way.
        var children = _children[Root.Id];
        var position = children.FindIndex(e => CompareNames(name, e.Name) < 0);
        children.Insert(position < 0 ? children.Count : position, stream);
        RebuildRootTree();
    }

    /// <summary>
    /// Removes a stream from the root storage, if it exists.
    /// </summary>
    public void RemoveStream(string name)
    {
        if (FindStream(name) is { } stream)
        {
            _children[Root.Id].Remove(stream);
            _entries[(int)stream.Id] = CompoundFileEntry.CreateFree(stream.Id);
            RebuildRootTree();
        }
    }

    /// <summary>
    /// Passes the content of a stream to the target in parts, which are only valid during the call.
    /// </summary>
    public void ReadContent(CompoundFileEntry stream, Action<ReadOnlySpan<byte>> target)
    {
        if (stream.NewContent != null)
        {
            target(stream.NewContent);
            return;
        }

        var buffer = new byte[BufferSize];
        foreach (var (offset, length) in GetRanges(stream))
        {
            var part = buffer.AsSpan(0, length);
            ReadSectors(offset, part);
            target(part);
        }
    }

    public byte[] ReadContent(CompoundFileEntry stream)
    {
        using var content = new MemoryStream();
        ReadContent(stream, content.Write);
        return content.ToArray();
    }

    /// <summary>
    /// Writes the changed compound file to the file from which it was read.
    /// </summary>
    public void Save()
    {
        using var temporary = new FileStream(Path.GetTempFileName(), FileMode.Open, FileAccess.ReadWrite, FileShare.None,
            BufferSize, FileOptions.DeleteOnClose);
        new CompoundFileWriter(this, temporary).Write();
        temporary.Position = 0;
        _file.Position = 0;
        temporary.CopyTo(_file);
        _file.SetLength(temporary.Length);
    }

    private void ReadFat(byte[] header)
    {
        ReadFatSectors(header.AsSpan(HeaderDifatOffset));
        var difatSector = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(68));
        for (var i = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(72)); i > 0; i--)
        {
            var sector = ReadSector(difatSector);
            ReadFatSectors(sector.AsSpan(0, _sectorSize - sizeof(uint)));
            difatSector = BinaryPrimitives.ReadUInt32LittleEndian(sector.AsSpan(_sectorSize - sizeof(uint)));
        }

        void ReadFatSectors(ReadOnlySpan<byte> numbers)
        {
            for (; numbers.Length > 0; numbers = numbers[sizeof(uint)..])
            {
                var number = BinaryPrimitives.ReadUInt32LittleEndian(numbers);
                if (number != SectorTable.FreeSector)
                {
                    _fat.AddEncoded(ReadSector(number));
                }
            }
        }
    }

    private void ReadDirectory(uint startSector)
    {
        foreach (var sector in _fat.GetChain(startSector))
        {
            var data = ReadSector(sector);
            for (var offset = 0; offset < data.Length; offset += CompoundFileEntry.EncodedSize)
            {
                _entries.Add(CompoundFileEntry.TryRead((uint)_entries.Count, data.AsSpan(offset, CompoundFileEntry.EncodedSize), _sectorSize != 512) ??
                             throw new InvalidDataException("The compound file contains an invalid directory entry"));
            }
        }

        if (_entries.Count == 0 || !Root.IsRoot)
        {
            throw new InvalidDataException("The compound file has no root storage");
        }

        var visited = new HashSet<uint>();
        var storages = new Queue<CompoundFileEntry>([Root]);
        while (storages.TryDequeue(out var storage))
        {
            var children = ReadChildren(storage, visited);
            _children.Add(storage.Id, children);
            foreach (var child in children.Where(c => c.IsStorage))
            {
                storages.Enqueue(child);
            }
        }
    }

    /// <summary>
    /// Reads the search tree of a storage in its order.
    /// </summary>
    private List<CompoundFileEntry> ReadChildren(CompoundFileEntry storage, HashSet<uint> visited)
    {
        var children = new List<CompoundFileEntry>();
        var parents = new Stack<CompoundFileEntry>();
        var id = storage.Child;
        while (id != CompoundFileEntry.NoEntry || parents.Count > 0)
        {
            for (; id != CompoundFileEntry.NoEntry; id = parents.Peek().Left)
            {
                if (id >= _entries.Count || _entries[(int)id].IsFree || _entries[(int)id].IsRoot || !visited.Add(id))
                {
                    throw new InvalidDataException("The directory of the compound file is damaged");
                }

                parents.Push(_entries[(int)id]);
            }

            var child = parents.Pop();
            children.Add(child);
            id = child.Right;
        }

        return children;
    }

    private void RebuildRootTree()
    {
        var children = _children[Root.Id];
        Root.Child = Build(0, children.Count);

        uint Build(int start, int end)
        {
            if (start == end)
            {
                return CompoundFileEntry.NoEntry;
            }

            var middle = (start + end) / 2;
            children[middle].SetSiblings(Build(start, middle), Build(middle + 1, end));
            return children[middle].Id;
        }
    }

    /// <summary>
    /// Compares names in the order of the search tree: shorter names first, then the characters in upper case.
    /// </summary>
    private static int CompareNames(string a, string b)
    {
        if (a.Length != b.Length)
        {
            return a.Length.CompareTo(b.Length);
        }

        for (var i = 0; i < a.Length; i++)
        {
            var difference = char.ToUpperInvariant(a[i]).CompareTo(char.ToUpperInvariant(b[i]));
            if (difference != 0)
            {
                return difference;
            }
        }

        return 0;
    }

    /// <summary>
    /// Gets the parts of the file which contain the stream. Sectors which follow each other are combined.
    /// </summary>
    private IEnumerable<(long Offset, int Length)> GetRanges(CompoundFileEntry stream)
    {
        var remaining = stream.Length;
        if (remaining == 0)
        {
            yield break;
        }

        var isMini = remaining < MiniStreamCutoff;
        var unit = isMini ? MiniSectorSize : _sectorSize;
        long start = 0;
        var length = 0;
        foreach (var sector in (isMini ? _miniFat : _fat).GetChain(stream.StartSector))
        {
            var offset = isMini ? GetMiniSectorOffset(sector) : GetSectorOffset(sector);
            if (offset != start + length || length + unit > BufferSize)
            {
                if (length > 0)
                {
                    yield return (start, length);
                }

                (start, length) = (offset, 0);
            }

            var count = (int)Math.Min(unit, remaining);
            length += count;
            remaining -= count;
            if (remaining == 0)
            {
                yield return (start, length);
                yield break;
            }
        }

        throw new InvalidDataException("A stream of the compound file is incomplete");
    }

    private long GetMiniSectorOffset(uint miniSector)
    {
        var (index, offset) = Math.DivRem(miniSector * (long)MiniSectorSize, _sectorSize);
        return index < _miniStreamSectors.Count
            ? GetSectorOffset(_miniStreamSectors[(int)index]) + offset
            : throw new InvalidDataException("A stream of the compound file is incomplete");
    }

    private long GetSectorOffset(uint sector)
    {
        var offset = (sector + 1L) * _sectorSize;
        return offset < _file.Length
            ? offset
            : throw new InvalidDataException("The compound file is incomplete");
    }

    private byte[] ReadSector(uint sector)
    {
        var data = new byte[_sectorSize];
        ReadSectors(GetSectorOffset(sector), data);
        return data;
    }

    /// <summary>
    /// Reads complete sectors. The last sector of a file can be cut off, the missing part counts as zero.
    /// </summary>
    private void ReadSectors(long offset, Span<byte> data)
    {
        _file.Position = offset;
        var length = _file.ReadAtLeast(data, data.Length, throwOnEndOfStream: false);
        data[length..].Clear();
    }
}
