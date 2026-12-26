using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;

namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// A file in a package.
/// </summary>
internal sealed record PackageFile
{
    public const ushort Stored = 0;
    public const ushort Deflated = 8;

    private const uint CentralHeaderSignature = 0x02014B50;
    private const uint MaxValue32 = 0xFFFFFFFE;
    private const ushort Zip64ExtraField = 1;

    /// <summary>The name in the archive, which is percent-encoded.</summary>
    public required string Name { get; init; }

    public required ushort VersionMadeBy { get; init; }
    public required ushort VersionNeeded { get; init; }
    public required ushort Flags { get; init; }
    public required ushort Method { get; init; }

    /// <summary>The time and date in the format of MS-DOS.</summary>
    public required uint Time { get; init; }

    public required uint Checksum { get; init; }
    public required long Length { get; init; }

    /// <summary>The compressed content.</summary>
    public required PackagePart Data { get; init; }

    /// <summary>Everything which is stored for the file in front of the central directory: header, data and optional descriptor.</summary>
    public required IReadOnlyList<PackagePart> Record { get; init; }

    public long RecordLength => Record.Sum(part => part.Length);

    /// <summary>
    /// Opens the uncompressed content.
    /// </summary>
    public Stream Open()
    {
        var data = new PackagePartStream(Data);
        return Method == Stored ? data : new DeflateStream(data, CompressionMode.Decompress);
    }

    /// <exception cref="InvalidDataException">The content is damaged.</exception>
    public byte[] ReadContent()
    {
        using var content = Open();
        var bytes = new byte[checked((int)Length)];
        return content.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false) == bytes.Length
            ? bytes
            : throw new InvalidDataException($"The file '{Name}' in the package is damaged");
    }

    /// <summary>
    /// Writes the header in the central directory. Large values are only written in the extra field if they need it.
    /// </summary>
    public void WriteCentralHeader(BinaryWriter writer, long offset)
    {
        var largeValues = new[] { Length, Data.Length, offset }.Where(value => value > MaxValue32).ToArray();
        var name = Encoding.UTF8.GetBytes(Name);
        writer.Write(CentralHeaderSignature);
        writer.Write(VersionMadeBy);
        writer.Write(VersionNeeded);
        writer.Write(Flags);
        writer.Write(Method);
        writer.Write(Time);
        writer.Write(Checksum);
        writer.Write(Limit(Data.Length));
        writer.Write(Limit(Length));
        writer.Write((ushort)name.Length);
        writer.Write((ushort)(largeValues.Length == 0 ? 0 : 4 + 8 * largeValues.Length));
        writer.Write(new byte[10]); // comment, disk and attributes
        writer.Write(Limit(offset));
        writer.Write(name);
        if (largeValues.Length > 0)
        {
            writer.Write(Zip64ExtraField);
            writer.Write((ushort)(8 * largeValues.Length));
            foreach (var value in largeValues)
            {
                writer.Write(value);
            }
        }

        static uint Limit(long value) => value > MaxValue32 ? uint.MaxValue : (uint)value;
    }
}
