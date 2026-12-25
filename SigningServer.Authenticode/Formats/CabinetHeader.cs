using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// The part of a cabinet in front of the file entries: the header itself and the folder entries.
/// </summary>
/// <remarks>
/// The header can have a reserved area, which starts with the lengths of its two parts: data of an application and the
/// reference to the signature, which is stored behind the cabinet.
/// </remarks>
internal sealed class CabinetHeader
{
    private const int FixedSize = 36;
    private const int CabinetSizeOffset = 8;
    private const int FilesOffset = 16;
    private const int FlagsOffset = 30;
    private const int ReserveSizesLength = 4;
    private const int ReserveLengthsLength = 4;
    private const int ReferenceLength = 16;
    private const int MaxReserveSize = 60000;
    private const int MaxNameLength = 255;
    private const int FolderEntrySize = 8;
    private const int FileEntrySize = 16;

    [Flags]
    private enum HeaderFlags : ushort
    {
        PreviousCabinet = 1,
        NextCabinet = 2,
        Reserve = 4
    }

    /// <summary>The fields which every header has.</summary>
    private readonly byte[] _fixed;

    /// <summary>The size of the reserved area, or null if there is none.</summary>
    private readonly int? _reserveSize;

    /// <summary>The size of the reserved area of each folder entry.</summary>
    private readonly byte _folderReserveSize;

    private readonly byte[] _applicationData;

    /// <summary>The names of the previous and the next cabinet.</summary>
    private readonly byte[] _names;

    private readonly byte[] _folders;

    private CabinetHeader(byte[] fixedPart, int? reserveSize, byte folderReserveSize, byte[] applicationData, byte[] names, byte[] folders)
    {
        _fixed = fixedPart;
        _reserveSize = reserveSize;
        _folderReserveSize = folderReserveSize;
        _applicationData = applicationData;
        _names = names;
        _folders = folders;
    }

    /// <summary>The length of the header including the folder entries.</summary>
    public int Length => FixedSize + (_reserveSize + ReserveSizesLength ?? 0) + _names.Length + _folders.Length;

    /// <summary>The length of the cabinet without its signature.</summary>
    public uint CabinetSize => BinaryPrimitives.ReadUInt32LittleEndian(CabinetSizeField);

    /// <summary>The length of the cabinet as it is stored in the header.</summary>
    public ReadOnlySpan<byte> CabinetSizeField => _fixed.AsSpan(CabinetSizeOffset, 4);

    /// <summary>The size of the signature behind the cabinet, or 0 if there is none.</summary>
    public uint SignatureSize { get; private init; }

    /// <exception cref="InvalidDataException">The file is not a cabinet, is damaged or cannot be signed.</exception>
    public static CabinetHeader Read(Stream cabinet)
    {
        cabinet.Position = 0;
        using var reader = new BinaryReader(cabinet, Encoding.ASCII, leaveOpen: true);
        try
        {
            return Read(reader);
        }
        catch (EndOfStreamException e)
        {
            throw new InvalidDataException("The cabinet is incomplete", e);
        }
    }

    private static CabinetHeader Read(BinaryReader reader)
    {
        var fixedPart = ReadExactly(reader, FixedSize);
        if (!fixedPart.AsSpan().StartsWith("MSCF"u8) || fixedPart[24] != 3 || fixedPart[25] != 1)
        {
            throw new InvalidDataException("The file is not a cabinet of version 1.3");
        }

        int? reserveSize = null;
        byte folderReserveSize = 0;
        byte[] applicationData = [];
        uint signatureOffset = 0, signatureSize = 0;
        var flags = (HeaderFlags)BinaryPrimitives.ReadUInt16LittleEndian(fixedPart.AsSpan(FlagsOffset));
        if (flags.HasFlag(HeaderFlags.Reserve))
        {
            reserveSize = reader.ReadUInt16();
            folderReserveSize = reader.ReadByte();
            if (reserveSize > MaxReserveSize)
            {
                throw new InvalidDataException("The reserved space of the cabinet is too large");
            }

            if (reader.ReadByte() != 0)
            {
                throw new InvalidDataException("Cabinets with reserved space in their data blocks cannot be signed");
            }

            if (reserveSize > 0)
            {
                (applicationData, signatureOffset, signatureSize) = ReadReserve(ReadExactly(reader, reserveSize.Value));
            }
        }

        var names = new List<byte>();
        for (var i = 0; i < 2; i++)
        {
            if (flags.HasFlag(i == 0 ? HeaderFlags.PreviousCabinet : HeaderFlags.NextCabinet))
            {
                ReadName(reader, names);
                ReadName(reader, names);
            }
        }

        var folderCount = BinaryPrimitives.ReadUInt16LittleEndian(fixedPart.AsSpan(26));
        var folders = ReadExactly(reader, folderCount * (FolderEntrySize + folderReserveSize));
        var header = new CabinetHeader(fixedPart, reserveSize, folderReserveSize, applicationData, names.ToArray(), folders)
        {
            SignatureSize = signatureSize
        };
        header.EnsurePartsAreContiguous(reader);
        if ((signatureOffset != header.CabinetSize && signatureSize != 0) ||
            header.CabinetSize + (long)signatureSize != reader.BaseStream.Length)
        {
            throw new InvalidDataException("The cabinet contains unknown data");
        }

        return header;
    }

    private static (byte[] ApplicationData, uint SignatureOffset, uint SignatureSize) ReadReserve(byte[] reserve)
    {
        if (reserve.Length < ReserveLengthsLength)
        {
            throw new InvalidDataException("The reserved space of the cabinet is too small");
        }

        var applicationDataLength = BinaryPrimitives.ReadUInt16LittleEndian(reserve);
        var referenceLength = BinaryPrimitives.ReadUInt16LittleEndian(reserve.AsSpan(2));
        if (ReserveLengthsLength + applicationDataLength + referenceLength > reserve.Length)
        {
            throw new InvalidDataException("The reserved space of the cabinet has an unknown structure");
        }

        var applicationData = reserve.AsSpan(ReserveLengthsLength, applicationDataLength).ToArray();
        var reference = reserve.AsSpan(ReserveLengthsLength + applicationDataLength);
        return referenceLength == ReferenceLength
            ? (applicationData, BinaryPrimitives.ReadUInt32LittleEndian(reference), BinaryPrimitives.ReadUInt32LittleEndian(reference[4..]))
            : (applicationData, 0, 0);
    }

    /// <summary>
    /// Creates the header for the signed cabinet, where the reserved area has exactly the needed size.
    /// </summary>
    public CabinetHeader WithSpaceForSignature()
    {
        var reserveSize = ReserveLengthsLength + _applicationData.Length + ReferenceLength;
        reserveSize += Alignment.GetPadding(reserveSize, 4);
        var result = new CabinetHeader((byte[])_fixed.Clone(), reserveSize, _folderReserveSize, _applicationData, _names, (byte[])_folders.Clone());
        var flags = BinaryPrimitives.ReadUInt16LittleEndian(_fixed.AsSpan(FlagsOffset));
        BinaryPrimitives.WriteUInt16LittleEndian(result._fixed.AsSpan(FlagsOffset), (ushort)(flags | (ushort)HeaderFlags.Reserve));

        // Everything behind the header moves, and these are the only positions in a cabinet.
        var distance = result.Length - Length;
        if (CabinetSize + distance > int.MaxValue)
        {
            throw new InvalidDataException("Cabinets of 2 GB or more cannot be signed");
        }

        Move(result._fixed.AsSpan(CabinetSizeOffset));
        Move(result._fixed.AsSpan(FilesOffset));
        for (var offset = 0; offset < _folders.Length; offset += FolderEntrySize + _folderReserveSize)
        {
            Move(result._folders.AsSpan(offset));
        }

        return result;

        void Move(Span<byte> field) =>
            BinaryPrimitives.WriteUInt32LittleEndian(field, (uint)(BinaryPrimitives.ReadUInt32LittleEndian(field) + distance));
    }

    /// <summary>
    /// Writes the header with a reference to a signature of the given size, or without a reference if it is 0.
    /// </summary>
    public void Write(Stream cabinet, uint signatureSize)
    {
        cabinet.Position = 0;
        using var writer = new BinaryWriter(cabinet, Encoding.ASCII, leaveOpen: true);
        writer.Write(_fixed);
        if (_reserveSize is { } reserveSize)
        {
            writer.Write((ushort)reserveSize);
            writer.Write((ushort)_folderReserveSize);
            var end = cabinet.Position + reserveSize;
            writer.Write((ushort)_applicationData.Length);
            writer.Write((ushort)ReferenceLength);
            writer.Write(_applicationData);
            writer.Write(signatureSize == 0 ? 0 : CabinetSize);
            writer.Write(signatureSize);
            writer.Write(new byte[end - cabinet.Position]);
        }

        writer.Write(_names);
        writer.Write(_folders);
    }

    /// <summary>
    /// Adds the signed parts to the hash. The checksum, the sizes of the reserved areas and the reference to the signature are not signed.
    /// </summary>
    public void AppendTo(IncrementalHash hash)
    {
        hash.AppendData(_fixed, 0, 4);
        hash.AppendData(_fixed, CabinetSizeOffset, FixedSize - CabinetSizeOffset);
        Span<byte> applicationDataLength = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(applicationDataLength, (ushort)_applicationData.Length);
        hash.AppendData(applicationDataLength);
        hash.AppendData(_applicationData);
        hash.AppendData(_names);
        hash.AppendData(_folders);
    }

    /// <summary>
    /// Windows does not verify cabinets with gaps between the folder entries, the file entries and the data blocks.
    /// </summary>
    private void EnsurePartsAreContiguous(BinaryReader reader)
    {
        var position = (long)Length;
        EnsurePosition(_fixed.AsSpan(FilesOffset));
        var fileCount = BinaryPrimitives.ReadUInt16LittleEndian(_fixed.AsSpan(28));
        for (var i = 0; i < fileCount; i++)
        {
            reader.BaseStream.Position = position + FileEntrySize;
            var name = new List<byte>();
            ReadName(reader, name);
            position += FileEntrySize + name.Count;
        }

        for (var offset = 0; offset < _folders.Length; offset += FolderEntrySize + _folderReserveSize)
        {
            var blockCount = BinaryPrimitives.ReadUInt16LittleEndian(_folders.AsSpan(offset + 4));
            if (blockCount > 0)
            {
                EnsurePosition(_folders.AsSpan(offset));
            }

            for (var i = 0; i < blockCount; i++)
            {
                reader.BaseStream.Position = position + 4;
                position += 8 + reader.ReadUInt16();
            }
        }

        EnsurePosition(CabinetSizeField);

        void EnsurePosition(ReadOnlySpan<byte> field)
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(field) != position)
            {
                throw new InvalidDataException("The parts of the cabinet do not follow each other");
            }
        }
    }

    /// <summary>
    /// Reads a name including the terminating zero.
    /// </summary>
    private static void ReadName(BinaryReader reader, List<byte> name)
    {
        for (var length = 0; length <= MaxNameLength + 1; length++)
        {
            var character = reader.ReadByte();
            name.Add(character);
            if (character == 0)
            {
                return;
            }
        }

        throw new InvalidDataException("The cabinet contains a name which is too long");
    }

    private static byte[] ReadExactly(BinaryReader reader, int count)
    {
        var bytes = new byte[count];
        reader.BaseStream.ReadExactly(bytes);
        return bytes;
    }
}
