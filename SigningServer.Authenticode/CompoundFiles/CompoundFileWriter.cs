using System;
using System.IO;
using System.Linq;
using System.Text;

namespace SigningServer.Authenticode.CompoundFiles;

/// <summary>
/// Writes a complete compound file. The order of the entries stays the same, the sectors get a new order without gaps.
/// </summary>
/// <remarks>
/// The allocation table is at the end, because Windows does not verify files whose last sector is a chain of its own.
/// </remarks>
internal sealed class CompoundFileWriter(CompoundFile source, Stream target)
{
    private readonly int _sectorSize = source.SectorSize;
    private readonly SectorTable _fat = new();
    private readonly SectorTable _miniFat = new();

    public void Write()
    {
        target.Position = _sectorSize;
        using var miniStream = new MemoryStream();
        var directory = new byte[source.Entries.Count][];
        foreach (var entry in source.Entries.Skip(1))
        {
            directory[entry.Id] = entry.IsStream ? entry.Encode(WriteStream(entry, miniStream), entry.Length) : entry.Encode();
        }

        directory[0] = source.Root.Encode(WriteChain(miniStream.ToArray()), miniStream.Length);
        var miniFat = _miniFat.Encode(_sectorSize);
        var miniFatStart = WriteChain(miniFat);
        var directorySectors = GetSectorCount(directory.Length * (long)CompoundFileEntry.EncodedSize);
        var freeEntries = Enumerable.Range(directory.Length, directorySectors * _sectorSize / CompoundFileEntry.EncodedSize - directory.Length)
            .Select(id => CompoundFileEntry.CreateFree((uint)id).Encode());
        var directoryStart = WriteChain(directory.Concat(freeEntries).SelectMany(e => e).ToArray());
        WriteFatAndHeader(directoryStart, directorySectors, miniFatStart, miniFat.Length / _sectorSize);
        if (target.Length > int.MaxValue)
        {
            throw new InvalidDataException("Compound files of 2 GB or more are not supported");
        }
    }

    private uint WriteStream(CompoundFileEntry stream, MemoryStream miniStream)
    {
        if (stream.Length is > 0 and < CompoundFile.MiniStreamCutoff)
        {
            source.ReadContent(stream, miniStream.Write);
            var end = (miniStream.Length + CompoundFile.MiniSectorSize - 1) / CompoundFile.MiniSectorSize;
            miniStream.SetLength(end * CompoundFile.MiniSectorSize);
            miniStream.Position = miniStream.Length;
            return _miniFat.AddChain((int)end - _miniFat.Count);
        }

        source.ReadContent(stream, target.Write);
        FillSector();
        return _fat.AddChain(GetSectorCount(stream.Length));
    }

    private uint WriteChain(byte[] data)
    {
        target.Write(data);
        FillSector();
        return _fat.AddChain(GetSectorCount(data.Length));
    }

    private void WriteFatAndHeader(uint directoryStart, int directorySectors, uint miniFatStart, int miniFatSectors)
    {
        var (fatSectors, difatSectors) = GetFatSize(_fat.Count, _sectorSize);
        var difatStart = _fat.AddMarked(difatSectors, SectorTable.DifatSector);
        var fatStart = _fat.AddMarked(fatSectors, SectorTable.FatSector);
        using var writer = new BinaryWriter(target, Encoding.ASCII, leaveOpen: true);
        var entriesPerSector = _sectorSize / sizeof(uint) - 1;
        for (var i = 0; i < difatSectors; i++)
        {
            WriteFatSectorNumbers(CompoundFile.HeaderDifatCount + i * entriesPerSector, entriesPerSector);
            writer.Write(i + 1 < difatSectors ? difatStart + (uint)i + 1 : SectorTable.EndOfChain);
        }

        writer.Write(_fat.Encode(_sectorSize));

        var isVersion4 = _sectorSize == 4096;
        target.Position = 0;
        writer.Write(CompoundFile.Signature);
        writer.Write(new byte[16]);
        writer.Write((ushort)0x3E); // minor version
        writer.Write((ushort)(isVersion4 ? 4 : 3));
        writer.Write((ushort)0xFFFE); // byte order
        writer.Write((ushort)(isVersion4 ? 12 : 9)); // sector size as power of two
        writer.Write((ushort)6); // mini sector size as power of two
        writer.Write(new byte[6]);
        writer.Write(isVersion4 ? directorySectors : 0);
        writer.Write(fatSectors);
        writer.Write(directoryStart);
        writer.Write(0); // transaction number
        writer.Write(CompoundFile.MiniStreamCutoff);
        writer.Write(miniFatStart);
        writer.Write(miniFatSectors);
        writer.Write(difatSectors > 0 ? difatStart : SectorTable.EndOfChain);
        writer.Write(difatSectors);
        WriteFatSectorNumbers(0, CompoundFile.HeaderDifatCount);

        void WriteFatSectorNumbers(int first, int count)
        {
            for (var i = first; i < first + count; i++)
            {
                writer.Write(i < fatSectors ? fatStart + (uint)i : SectorTable.FreeSector);
            }
        }
    }

    /// <summary>
    /// Gets the number of sectors for the allocation table (FAT) and for the list of its sectors (DIFAT). Both also need entries in the table.
    /// </summary>
    internal static (int FatSectors, int DifatSectors) GetFatSize(int otherSectors, int sectorSize)
    {
        var entriesPerSector = sectorSize / sizeof(uint);
        var size = (FatSectors: 0, DifatSectors: 0);
        while (true)
        {
            var fatSectors = DivideUp(otherSectors + size.FatSectors + size.DifatSectors, entriesPerSector);
            var next = (fatSectors, DivideUp(Math.Max(0, fatSectors - CompoundFile.HeaderDifatCount), entriesPerSector - 1));
            if (next == size)
            {
                return size;
            }

            size = next;
        }
    }

    private int GetSectorCount(long length) => checked((int)((length + _sectorSize - 1) / _sectorSize));

    private void FillSector() => target.Write(new byte[(int)(-target.Position & (_sectorSize - 1))]);

    private static int DivideUp(int value, int divisor) => (value + divisor - 1) / divisor;
}
