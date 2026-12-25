using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

namespace SigningServer.Authenticode.CompoundFiles;

/// <summary>
/// An allocation table of a compound file. It contains the next sector for every sector.
/// </summary>
internal sealed class SectorTable
{
    public const uint DifatSector = 0xFFFFFFFC;
    public const uint FatSector = 0xFFFFFFFD;
    public const uint EndOfChain = 0xFFFFFFFE;
    public const uint FreeSector = 0xFFFFFFFF;

    private readonly List<uint> _next = [];

    public int Count => _next.Count;

    /// <summary>The number of sectors without the free ones at the end.</summary>
    public int UsedCount => _next.FindLastIndex(next => next != FreeSector) + 1;

    public void AddEncoded(ReadOnlySpan<byte> sector) => _next.AddRange(MemoryMarshal.Cast<byte, uint>(sector));

    /// <summary>
    /// Adds a chain of new sectors which follow each other.
    /// </summary>
    /// <returns>The first sector.</returns>
    public uint AddChain(int count)
    {
        if (count == 0)
        {
            return EndOfChain;
        }

        var start = (uint)_next.Count;
        for (var i = 1; i < count; i++)
        {
            _next.Add((uint)_next.Count + 1);
        }

        _next.Add(EndOfChain);
        return start;
    }

    /// <summary>
    /// Adds sectors which are not part of a chain.
    /// </summary>
    /// <returns>The first sector.</returns>
    public uint AddMarked(int count, uint mark)
    {
        var start = (uint)_next.Count;
        for (var i = 0; i < count; i++)
        {
            _next.Add(mark);
        }

        return start;
    }

    public IEnumerable<uint> GetChain(uint start)
    {
        var count = 0;
        for (var sector = start; sector != EndOfChain; sector = _next[(int)sector])
        {
            if (sector >= _next.Count || ++count > _next.Count)
            {
                throw new InvalidDataException("The compound file contains an invalid chain of sectors");
            }

            yield return sector;
        }
    }

    public byte[] Encode(int sectorSize)
    {
        var table = new uint[(_next.Count * sizeof(uint) + sectorSize - 1) / sectorSize * (sectorSize / sizeof(uint))];
        Array.Fill(table, FreeSector);
        _next.CopyTo(table);
        return MemoryMarshal.AsBytes(table.AsSpan()).ToArray();
    }
}
