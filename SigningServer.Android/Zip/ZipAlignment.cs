using System;
using System.Buffers.Binary;
using System.IO;
using System.Numerics;

namespace SigningServer.Android.Zip;

/// <summary>
/// Aligns the uncompressed files of an APK so that Android can map them into memory.
/// </summary>
/// <remarks>
/// Follows <c>ApkSigner</c> of the Android Open Source Project
/// (https://android.googlesource.com/platform/tools/apksig), Copyright (C) 2016 The Android Open Source Project,
/// licensed under the Apache License, Version 2.0.
/// </remarks>
internal static class ZipAlignment
{
    /// <summary>
    /// The page size of devices with 16 KB pages. This also satisfies devices with 4 KB pages.
    /// </summary>
    private const int LibraryAlignment = 16384;

    private const int DefaultAlignment = 4;
    private const ushort AlignmentExtraId = 0xd935;

    /// <summary>
    /// Gets the alignment needed for the entry, or 0 if there is none.
    /// </summary>
    /// <param name="entry">The entry in the APK.</param>
    /// <param name="localExtra">The extra field of the local file header, which might request a specific alignment.</param>
    public static int GetAlignment(ZipEntry entry, ReadOnlySpan<byte> localExtra)
    {
        if (entry.Method != ZipEntry.MethodStored)
        {
            return 0;
        }

        var minimum = entry.Name.EndsWith(".so", StringComparison.Ordinal) ? LibraryAlignment : DefaultAlignment;
        if (ZipReader.FindExtra(localExtra, AlignmentExtraId) is not { Length: >= 6 } field)
        {
            return minimum;
        }

        var requested = BinaryPrimitives.ReadUInt16LittleEndian(localExtra[(field.Offset + 4)..]);
        return BitOperations.IsPow2(requested) ? int.Max(minimum, requested) : minimum;
    }

    /// <summary>
    /// Creates an extra field which moves the data following it to an aligned position.
    /// </summary>
    /// <param name="original">The extra field to extend.</param>
    /// <param name="extraOffset">The position of the extra field in the file.</param>
    /// <param name="alignment">The required alignment.</param>
    public static byte[] CreateExtra(ReadOnlySpan<byte> original, long extraOffset, int alignment)
    {
        using var result = new MemoryStream();
        for (var offset = 0; offset + 4 <= original.Length;)
        {
            var id = BinaryPrimitives.ReadUInt16LittleEndian(original[offset..]);
            var length = 4 + BinaryPrimitives.ReadUInt16LittleEndian(original[(offset + 2)..]);
            if (offset + length > original.Length)
            {
                break;
            }

            var isPadding = id == 0 && length == 4;
            if (!isPadding && id != AlignmentExtraId)
            {
                result.Write(original.Slice(offset, length));
            }

            offset += length;
        }

        var dataOffset = extraOffset + result.Length + 6;
        var padding = (int)((alignment - dataOffset % alignment) % alignment);
        if (result.Length + 6 + padding > ushort.MaxValue)
        {
            throw new InvalidDataException("The extra field of a ZIP entry is too large to align the entry");
        }

        Span<byte> field = stackalloc byte[6];
        BinaryPrimitives.WriteUInt16LittleEndian(field, AlignmentExtraId);
        BinaryPrimitives.WriteUInt16LittleEndian(field[2..], (ushort)(2 + padding));
        BinaryPrimitives.WriteUInt16LittleEndian(field[4..], (ushort)alignment);
        result.Write(field);
        result.Write(new byte[padding]);
        return result.ToArray();
    }
}
