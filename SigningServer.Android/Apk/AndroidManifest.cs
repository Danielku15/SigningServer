using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;

namespace SigningServer.Android.Apk;

/// <summary>
/// Reads information from the binary <c>AndroidManifest.xml</c> of an APK.
/// </summary>
/// <remarks>
/// Follows the Android Open Source Project (https://android.googlesource.com/platform/tools/apksig),
/// Copyright (C) 2016 The Android Open Source Project, licensed under the Apache License, Version 2.0.
/// </remarks>
internal static class AndroidManifest
{
    public const string EntryName = "AndroidManifest.xml";

    /// <summary>The highest size of a manifest which is read. Real ones are smaller than 1 MB.</summary>
    public const int MaxSize = 32 * 1024 * 1024;

    // Longer strings can't be an element or value of interest.
    private const int MaxStringLength = 1024;

    private const ushort ChunkStringPool = 0x0001;
    private const ushort ChunkXml = 0x0003;
    private const ushort ChunkStartElement = 0x0102;
    private const ushort ChunkEndElement = 0x0103;
    private const ushort ChunkResourceMap = 0x0180;
    private const uint AttributeMinSdkVersion = 0x0101020c;
    private const uint NoNamespace = uint.MaxValue;

    /// <summary>
    /// Gets the lowest API level the app can be installed on.
    /// </summary>
    /// <exception cref="InvalidDataException">The manifest is malformed.</exception>
    public static int GetMinSdkVersion(byte[] manifest)
    {
        try
        {
            return ReadMinSdkVersion(manifest);
        }
        catch (Exception e) when (e is ArgumentOutOfRangeException or OverflowException)
        {
            throw new InvalidDataException($"Malformed {EntryName}", e);
        }
    }

    private static int ReadMinSdkVersion(ReadOnlySpan<byte> manifest)
    {
        var result = 1;
        var depth = 0;
        ReadOnlySpan<byte> stringPool = default, resourceMap = default;
        var xml = ReadXmlContent(manifest);
        while (TryReadChunk(ref xml, out var type, out var headerSize, out var chunk))
        {
            var content = chunk[headerSize..];
            switch (type)
            {
                case ChunkStringPool:
                    stringPool = chunk;
                    break;
                case ChunkResourceMap:
                    resourceMap = content;
                    break;
                case ChunkEndElement:
                    depth--;
                    break;
                case ChunkStartElement:
                    depth++;
                    if (depth == 2 && UInt32(content, 0) == NoNamespace &&
                        ReadString(stringPool, UInt32(content, 4)) == "uses-sdk")
                    {
                        result = int.Max(result, ReadMinSdkVersion(content, stringPool, resourceMap));
                    }

                    break;
            }
        }

        return result;
    }

    private static int ReadMinSdkVersion(ReadOnlySpan<byte> element, ReadOnlySpan<byte> stringPool, ReadOnlySpan<byte> resourceMap)
    {
        int start = UInt16(element, 8), size = UInt16(element, 10), count = UInt16(element, 12);
        for (var i = 0; i < count; i++)
        {
            var attribute = element.Slice(start + i * size, size);
            var name = UInt32(attribute, 4);
            if (name >= resourceMap.Length / 4 || UInt32(resourceMap, (int)name * 4) != AttributeMinSdkVersion)
            {
                continue;
            }

            var value = UInt32(attribute, 16);
            return attribute[15] switch
            {
                0x03 => GetSdkVersionForCodename(ReadString(stringPool, value)),
                0x10 or 0x11 => (int)value,
                _ => throw new InvalidDataException($"The minSdkVersion in {EntryName} is not a number")
            };
        }

        return 1;
    }

    /// <summary>
    /// Preview versions of Android use the first letter of their name instead of a number. As the name does not say
    /// which preview is meant, the API level of the release before is used.
    /// </summary>
    internal static int GetSdkVersionForCodename(string codename)
    {
        switch (codename)
        {
            case "Baklava":
                return 34;
            case "CinnamonBun":
                return 35;
            case "CANARY":
            case "DEV":
                return 9999;
        }

        return codename.Length == 0 ? throw new InvalidDataException("The minSdkVersion is empty") : codename[0] switch
        {
            'A' or 'B' => 1,
            'C' => 2,
            'D' => 3,
            'E' => 4,
            'F' => 7,
            'G' => 8,
            'H' => 10,
            'I' => 13,
            'J' => 15,
            'K' => 18,
            'L' => 20,
            'M' => 22,
            'N' => 23,
            >= 'O' and <= 'Z' => 25 + (codename[0] - 'O'),
            _ => throw new InvalidDataException($"Unknown minSdkVersion '{codename}' in {EntryName}")
        };
    }

    private static ReadOnlySpan<byte> ReadXmlContent(ReadOnlySpan<byte> manifest)
    {
        while (TryReadChunk(ref manifest, out var type, out var headerSize, out var chunk))
        {
            if (type == ChunkXml)
            {
                return chunk[headerSize..];
            }
        }

        throw new InvalidDataException($"{EntryName} is not in the binary format of an APK");
    }

    /// <remarks>Android ignores incomplete data at the end.</remarks>
    private static bool TryReadChunk(scoped ref ReadOnlySpan<byte> data, out ushort type, out int headerSize, out ReadOnlySpan<byte> chunk)
    {
        type = 0;
        headerSize = 0;
        chunk = default;
        if (data.Length < 8 || UInt32(data, 4) > data.Length)
        {
            return false;
        }

        type = UInt16(data, 0);
        headerSize = UInt16(data, 2);
        var size = (int)UInt32(data, 4);
        if (headerSize < 8 || headerSize > size)
        {
            throw new InvalidDataException($"Malformed {EntryName}");
        }

        chunk = data[..size];
        data = data[size..];
        return true;
    }

    private static string ReadString(ReadOnlySpan<byte> stringPool, uint index)
    {
        var headerSize = UInt16(stringPool, 2);
        if (index >= UInt32(stringPool, 8))
        {
            throw new InvalidDataException($"Malformed {EntryName}");
        }

        var isUtf8 = (UInt32(stringPool, 16) & 0x100) != 0;
        var text = stringPool[checked((int)(UInt32(stringPool, 20) + UInt32(stringPool, headerSize + (int)index * 4)))..];
        if (isUtf8)
        {
            ReadUtf8Length(ref text);
            var length = ReadUtf8Length(ref text);
            return Encoding.UTF8.GetString(text[..length][..int.Min(length, MaxStringLength)]);
        }

        int charCount = UInt16(text, 0);
        text = text[2..];
        if ((charCount & 0x8000) != 0)
        {
            charCount = ((charCount & 0x7fff) << 16) | UInt16(text, 0);
            text = text[2..];
        }

        return Encoding.Unicode.GetString(text[..checked(charCount * 2)][..(int.Min(charCount, MaxStringLength) * 2)]);
    }

    private static int ReadUtf8Length(ref ReadOnlySpan<byte> text)
    {
        int length = text[..1][0];
        if ((length & 0x80) == 0)
        {
            text = text[1..];
            return length;
        }

        length = ((length & 0x7f) << 8) | text[..2][1];
        text = text[2..];
        return length;
    }

    private static ushort UInt16(ReadOnlySpan<byte> data, int offset) => BinaryPrimitives.ReadUInt16LittleEndian(data[offset..]);
    private static uint UInt32(ReadOnlySpan<byte> data, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(data[offset..]);
}
