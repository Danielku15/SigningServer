using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// PE images like exe, dll and sys files (Docs/authenticode/pe.md).
/// </summary>
public sealed class PortableExecutableFormat : IAuthenticodeFormat
{
    private const int TableAlignment = 8;
    private const int CertificateHeaderSize = 8;
    private const ushort CertificateRevision2 = 0x0200;
    private const ushort CertificateTypePkcsSignedData = 0x0002;

    /// <summary>
    /// <c>SpcPeImageData</c> without flags and with an empty file name. The values have no meaning anymore.
    /// </summary>
    private static readonly byte[] ImageData = [0x30, 0x09, 0x03, 0x01, 0x00, 0xA0, 0x04, 0xA2, 0x02, 0x80, 0x00];

    /// <inheritdoc />
    public bool IsSigned(Stream file)
    {
        var layout = PortableExecutableLayout.Read(file);
        if (ReadSignature(file, layout) is not { } signature)
        {
            return false;
        }

        var content = SpcIndirectDataContent.FromSignature(signature);
        return content.Digest.Span.SequenceEqual(ComputeDigest(file, layout, content.HashAlgorithm));
    }

    /// <inheritdoc />
    public async Task SignAsync(Stream file, AuthenticodeSigner signer, CancellationToken cancellationToken)
    {
        var layout = PortableExecutableLayout.Read(file);
        if (layout.ContentLength + GetPadding(layout.ContentLength) > uint.MaxValue)
        {
            throw new InvalidDataException("PE images of 4 GB or more cannot be signed");
        }

        var content = new SpcIndirectDataContent(ObjectIdentifiers.SpcPeImageData, ImageData, signer.HashAlgorithm,
            ComputeDigest(file, layout, signer.HashAlgorithm));
        var signature = await signer.SignAsync(content.ToSignedContent(), cancellationToken);

        file.Position = layout.ContentLength;
        file.Write(new byte[GetPadding(layout.ContentLength)]);
        var tableOffset = file.Position;
        file.Write(CreateCertificateTable(signature));
        file.SetLength(file.Position);
        UpdateHeaders(file, layout, (uint)tableOffset, (uint)(file.Length - tableOffset));
    }

    /// <inheritdoc />
    public void RemoveSignature(Stream file)
    {
        var layout = PortableExecutableLayout.Read(file);
        if (layout.CertificateTableSize != 0)
        {
            file.SetLength(layout.ContentLength);
            UpdateHeaders(file, layout, 0, 0);
        }
    }

    /// <summary>
    /// Reads the first certificate of the table. Like Windows, all others are ignored.
    /// </summary>
    private static byte[]? ReadSignature(Stream image, PortableExecutableLayout layout)
    {
        if (layout.CertificateTableSize < CertificateHeaderSize)
        {
            return null;
        }

        var header = new byte[CertificateHeaderSize];
        image.Position = layout.ContentLength;
        image.ReadExactly(header);
        var length = BinaryPrimitives.ReadUInt32LittleEndian(header);
        var type = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(6));
        if (type != CertificateTypePkcsSignedData || length < CertificateHeaderSize || length > layout.CertificateTableSize)
        {
            return null;
        }

        var signature = new byte[length - CertificateHeaderSize];
        image.ReadExactly(signature);
        return signature;
    }

    private static byte[] CreateCertificateTable(byte[] signature)
    {
        var length = CertificateHeaderSize + signature.Length;
        var table = new byte[length + GetPadding(length)];
        BinaryPrimitives.WriteInt32LittleEndian(table, table.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(table.AsSpan(4), CertificateRevision2);
        BinaryPrimitives.WriteUInt16LittleEndian(table.AsSpan(6), CertificateTypePkcsSignedData);
        signature.CopyTo(table, CertificateHeaderSize);
        return table;
    }

    /// <summary>
    /// Computes the digest of everything except the fields which change when the signature is added.
    /// </summary>
    private static byte[] ComputeDigest(Stream image, PortableExecutableLayout layout, HashAlgorithmName hashAlgorithm)
    {
        using var hash = IncrementalHash.CreateHash(hashAlgorithm);
        var buffer = new byte[81920];
        AppendRange(0, layout.ChecksumOffset);
        AppendRange(layout.ChecksumOffset + PortableExecutableLayout.ChecksumSize, layout.CertificateTableEntryOffset);
        AppendRange(layout.CertificateTableEntryOffset + PortableExecutableLayout.CertificateTableEntrySize, layout.ContentLength);
        hash.AppendData(new byte[GetPadding(layout.ContentLength)]);
        return hash.GetHashAndReset();

        void AppendRange(long start, long end)
        {
            image.Position = start;
            while (image.Position < end)
            {
                var part = buffer.AsSpan(0, (int)Math.Min(buffer.Length, end - image.Position));
                image.ReadExactly(part);
                hash.AppendData(part);
            }
        }
    }

    private static void UpdateHeaders(Stream image, PortableExecutableLayout layout, uint tableOffset, uint tableSize)
    {
        WriteUInt32(layout.CertificateTableEntryOffset, tableOffset);
        WriteUInt32(layout.CertificateTableEntryOffset + 4, tableSize);
        WriteUInt32(layout.ChecksumOffset, 0); // The checksum is computed as if its own field was zero.
        WriteUInt32(layout.ChecksumOffset, ComputeChecksum(image));

        void WriteUInt32(long offset, uint value)
        {
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
            image.Position = offset;
            image.Write(bytes);
        }
    }

    /// <summary>
    /// Computes the sum of all 16 bit words with the carry added back, plus the length of the file.
    /// </summary>
    internal static uint ComputeChecksum(Stream image)
    {
        var buffer = new byte[81920];
        uint sum = 0;
        image.Position = 0;
        int count;
        while ((count = image.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false)) > 0)
        {
            if (count % 2 != 0)
            {
                buffer[count++] = 0;
            }

            for (var i = 0; i < count; i += 2)
            {
                sum += BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(i));
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
        }

        return sum + (uint)image.Length;
    }

    private static int GetPadding(long length) => (int)(-length & (TableAlignment - 1));
}
