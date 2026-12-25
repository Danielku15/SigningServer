using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace SigningServer.Authenticode.CompoundFiles;

/// <summary>
/// A directory entry of a compound file: a storage or a stream.
/// </summary>
/// <remarks>
/// The entry keeps its binary form. All fields which are not changed here stay as they are, whatever they contain.
/// </remarks>
internal sealed class CompoundFileEntry
{
    public const int EncodedSize = 128;
    public const uint NoEntry = 0xFFFFFFFF;

    private const int MaxNameSize = 64;
    private const int NameSizeOffset = 64;
    private const int TypeOffset = 66;
    private const int ColorOffset = 67;
    private const int LeftOffset = 68;
    private const int RightOffset = 72;
    private const int ChildOffset = 76;
    private const int StartSectorOffset = 116;
    private const int LengthOffset = 120;
    private const byte Black = 1;

    private enum EntryType : byte
    {
        Free = 0,
        Storage = 1,
        Stream = 2,
        Root = 5
    }

    private readonly byte[] _data;

    private CompoundFileEntry(uint id, byte[] data)
    {
        Id = id;
        _data = data;
        Name = IsFree ? "" : new string(MemoryMarshal.Cast<byte, char>(NameBytes));
    }

    /// <summary>The position in the directory.</summary>
    public uint Id { get; }

    public string Name { get; }

    /// <summary>The name in UTF-16LE without terminator. It is not necessarily valid Unicode.</summary>
    public ReadOnlySpan<byte> NameBytes => _data.AsSpan(0, BinaryPrimitives.ReadUInt16LittleEndian(_data.AsSpan(NameSizeOffset)) - 2);

    public ReadOnlySpan<byte> ClassId => _data.AsSpan(80, 16);
    public ReadOnlySpan<byte> StateBits => _data.AsSpan(96, 4);

    /// <summary>The creation and the modification time.</summary>
    public ReadOnlySpan<byte> Times => _data.AsSpan(100, 16);

    public ReadOnlySpan<byte> LengthBytes => _data.AsSpan(LengthOffset, 8);

    public bool IsRoot => Type == EntryType.Root;
    public bool IsStorage => Type is EntryType.Storage or EntryType.Root;
    public bool IsStream => Type == EntryType.Stream;
    public bool IsFree => Type == EntryType.Free;

    /// <summary>The first child of a storage in the sense of the tree structure, not of the order.</summary>
    public uint Child
    {
        get => ReadUInt32(ChildOffset);
        set => WriteUInt32(ChildOffset, value);
    }

    public uint Left => ReadUInt32(LeftOffset);
    public uint Right => ReadUInt32(RightOffset);

    public uint StartSector => ReadUInt32(StartSectorOffset);
    public long Length => BinaryPrimitives.ReadInt64LittleEndian(LengthBytes);

    /// <summary>The content of a new stream, or null if it is still in the file.</summary>
    public byte[]? NewContent { get; private init; }

    private EntryType Type => (EntryType)_data[TypeOffset];

    /// <param name="id">The position in the directory.</param>
    /// <param name="data">The binary form.</param>
    /// <param name="has64BitLength">Whether all bytes of the length are defined. Otherwise the upper half can contain anything.</param>
    public static CompoundFileEntry? TryRead(uint id, ReadOnlySpan<byte> data, bool has64BitLength)
    {
        var copy = data.ToArray();
        if (!has64BitLength)
        {
            copy.AsSpan(LengthOffset + 4, 4).Clear();
        }

        var nameSize = BinaryPrimitives.ReadUInt16LittleEndian(copy.AsSpan(NameSizeOffset));
        var isValid = (EntryType)copy[TypeOffset] switch
        {
            EntryType.Free => true,
            EntryType.Storage or EntryType.Stream or EntryType.Root => nameSize is >= 2 and <= MaxNameSize && nameSize % 2 == 0,
            _ => false
        };
        return isValid ? new CompoundFileEntry(id, copy) : null;
    }

    public static CompoundFileEntry CreateFree(uint id)
    {
        var data = new byte[EncodedSize];
        data.AsSpan(LeftOffset, 12).Fill(0xFF);
        return new CompoundFileEntry(id, data);
    }

    public static CompoundFileEntry CreateStream(uint id, string name, byte[] content)
    {
        var data = new byte[EncodedSize];
        MemoryMarshal.AsBytes(name.AsSpan()).CopyTo(data);
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(NameSizeOffset), (ushort)((name.Length + 1) * 2));
        data[TypeOffset] = (byte)EntryType.Stream;
        data.AsSpan(LeftOffset, 12).Fill(0xFF);
        BinaryPrimitives.WriteInt64LittleEndian(data.AsSpan(LengthOffset), content.Length);
        return new CompoundFileEntry(id, data) { NewContent = content };
    }

    /// <summary>
    /// Sets the position in the search tree. A tree with only black entries is always valid.
    /// </summary>
    public void SetSiblings(uint left, uint right)
    {
        WriteUInt32(LeftOffset, left);
        WriteUInt32(RightOffset, right);
        _data[ColorOffset] = Black;
    }

    public byte[] Encode(uint startSector, long length)
    {
        var data = (byte[])_data.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(StartSectorOffset), startSector);
        BinaryPrimitives.WriteInt64LittleEndian(data.AsSpan(LengthOffset), length);
        return data;
    }

    public byte[] Encode() => _data;

    private uint ReadUInt32(int offset) => BinaryPrimitives.ReadUInt32LittleEndian(_data.AsSpan(offset));
    private void WriteUInt32(int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(_data.AsSpan(offset), value);
}
