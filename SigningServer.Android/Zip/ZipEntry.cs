using System.Collections.Generic;
using System.Linq;

namespace SigningServer.Android.Zip;

/// <summary>
/// The central directory information of a file in a ZIP archive, with ZIP64 values already resolved.
/// </summary>
internal sealed record ZipEntry
{
    public const ushort DataDescriptorFlag = 0x0008;
    public const ushort Utf8Flag = 0x0800;
    public const ushort MethodStored = 0;
    public const ushort MethodDeflated = 8;

    public required string Name { get; init; }
    public required byte[] NameBytes { get; init; }
    public ushort VersionMadeBy { get; init; }
    public ushort VersionNeeded { get; init; }
    public ushort Flags { get; init; }
    public ushort Method { get; init; }
    public ushort Time { get; init; }
    public ushort Date { get; init; }
    public uint Crc32 { get; init; }
    public long CompressedSize { get; init; }
    public long UncompressedSize { get; init; }
    public ushort InternalAttributes { get; init; }
    public uint ExternalAttributes { get; init; }

    /// <summary>The offset of the local file header from the start of the file.</summary>
    public long LocalHeaderOffset { get; init; }

    /// <summary>The extra fields of the central directory without the ZIP64 field.</summary>
    public byte[] Extra { get; init; } = [];

    public byte[] Comment { get; init; } = [];

    public bool IsDirectory => Name.EndsWith('/');

    /// <summary>
    /// Gets the date and time for files which are added to an archive with the given entries. The current time is not
    /// used to keep the result reproducible.
    /// </summary>
    public static (ushort Date, ushort Time) GetNewestTimestamp(IEnumerable<ZipEntry> entries) =>
        entries.Select(e => (e.Date, e.Time)).DefaultIfEmpty(((ushort)0x3a21, (ushort)0)).Max();
}
