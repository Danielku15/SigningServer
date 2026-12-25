using System.IO;
using System.Text;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// The parts of a PE image which matter for its signature.
/// </summary>
/// <param name="ChecksumOffset">The position of the checksum.</param>
/// <param name="CertificateTableEntryOffset">The position of the directory entry with the position and size of the certificate table.</param>
/// <param name="ContentLength">The length of the image without the certificate table, which is always at the end.</param>
/// <param name="CertificateTableSize">The size of the certificate table, or 0 if there is none.</param>
internal sealed record PortableExecutableLayout(
    long ChecksumOffset,
    long CertificateTableEntryOffset,
    long ContentLength,
    uint CertificateTableSize)
{
    public const int ChecksumSize = 4;
    public const int CertificateTableEntrySize = 8;

    private const uint PeSignature = 0x00004550;
    private const int SectionHeaderSize = 40;
    private const int CertificateTableIndex = 4;

    /// <exception cref="InvalidDataException">The file is not a PE image, is damaged or cannot hold a signature.</exception>
    public static PortableExecutableLayout Read(Stream image)
    {
        using var reader = new BinaryReader(image, Encoding.ASCII, leaveOpen: true);
        try
        {
            return Read(reader, image.Length);
        }
        catch (EndOfStreamException e)
        {
            throw new InvalidDataException("The headers of the PE image are incomplete", e);
        }
    }

    private static PortableExecutableLayout Read(BinaryReader reader, long fileLength)
    {
        var peOffset = ReadUInt32(0x3C);
        if (ReadUInt32(peOffset) != PeSignature)
        {
            throw new InvalidDataException("The file is not a PE image");
        }

        var sectionCount = ReadUInt16(peOffset + 6);
        var optionalHeaderSize = ReadUInt16(peOffset + 20);
        var optionalHeader = peOffset + 24L;
        var directories = ReadUInt16(optionalHeader) switch
        {
            0x10B => 96, // PE32
            0x20B => 112, // PE32+
            var magic => throw new InvalidDataException($"PE images of the type 0x{magic:X} are not supported")
        };

        var directoryCount = ReadUInt32(optionalHeader + directories - 4);
        var entry = directories + CertificateTableIndex * CertificateTableEntrySize;
        if (directoryCount <= CertificateTableIndex || entry + CertificateTableEntrySize > optionalHeaderSize)
        {
            throw new InvalidDataException("The headers of the PE image have no space for a signature");
        }

        var tableOffset = ReadUInt32(optionalHeader + entry);
        var tableSize = ReadUInt32(optionalHeader + entry + 4);
        var hasTable = tableOffset != 0 && tableSize != 0;
        if (hasTable && (long)tableOffset + tableSize != fileLength)
        {
            throw new InvalidDataException("The certificate table is not at the end of the PE image");
        }

        var contentLength = hasTable ? tableOffset : fileLength;
        var sectionTable = optionalHeader + optionalHeaderSize;
        if (sectionTable + sectionCount * SectionHeaderSize > contentLength)
        {
            throw new InvalidDataException("The headers of the PE image are incomplete");
        }

        for (var i = 0; i < sectionCount; i++)
        {
            var header = sectionTable + i * SectionHeaderSize;
            var size = ReadUInt32(header + 16);
            var offset = ReadUInt32(header + 20);
            if (size != 0 && (long)offset + size > contentLength)
            {
                throw new InvalidDataException("The sections of the PE image are incomplete");
            }
        }

        return new PortableExecutableLayout(optionalHeader + 64, optionalHeader + entry, contentLength, hasTable ? tableSize : 0);

        ushort ReadUInt16(long offset)
        {
            reader.BaseStream.Position = offset;
            return reader.ReadUInt16();
        }

        uint ReadUInt32(long offset)
        {
            reader.BaseStream.Position = offset;
            return reader.ReadUInt32();
        }
    }
}
