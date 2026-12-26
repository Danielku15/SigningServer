using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Xml.Linq;
using SigningServer.Authenticode.Formats;

namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// An encrypted package or bundle (Docs/authenticode/app-package.md, Encrypted packages). The key is not needed to sign it.
/// </summary>
/// <remarks>
/// The file consists of a header, the stored files and a footer which lists them. Catalogs and signatures follow behind the footer.
/// Changes of <see cref="Signature"/> and <see cref="Catalog"/> are not written before <see cref="WriteHeader"/>.
/// </remarks>
internal sealed class EncryptedPackage
{
    private const string ManifestName = "AppxManifest.xml";
    private const string BundleManifestName = @"AppxMetadata\AppxBundleManifest.xml";
    private const int MinHeaderSize = 88;
    private const int MaxHeaderSize = 1 << 20;
    private const int HeaderSizeField = 4;
    private const int VersionField = 12;
    private const int FooterOffsetField = 14;
    private const int FooterSizeField = 22;
    private const int FileCountField = 30;
    private const int SignatureField = 38;
    private const int CatalogField = 56;
    private const int ContentCountField = 74;
    private const int KeyCountField = 86;
    private const int FooterEntrySize = 40;
    private const ushort Version = 1;
    private const ushort NoKey = 0xFFFF;

    private readonly Stream _file;
    private readonly long _start;
    private readonly byte[] _header;
    private readonly long _footerOffset;

    private EncryptedPackage(Stream file, long start)
    {
        _file = file;
        _start = start;
        var header = ReadRange(start, MinHeaderSize);
        IsBundle = header.AsSpan().StartsWith("EXBH"u8);
        if (!IsBundle && !header.AsSpan().StartsWith("EXPH"u8) || BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(VersionField)) != Version)
        {
            throw new InvalidDataException("The file is not an encrypted package");
        }

        var headerSize = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(HeaderSizeField));
        Ensure(headerSize is >= MinHeaderSize and <= MaxHeaderSize);
        _header = ReadRange(start, (int)headerSize);

        _footerOffset = ReadNumber(_header, FooterOffsetField, file.Length);
        var footerSize = ReadNumber(_header, FooterSizeField, MaxHeaderSize * (long)FooterEntrySize);
        var fileCount = ReadNumber(_header, FileCountField, int.MaxValue);
        Ensure(_footerOffset >= headerSize && fileCount > 0 && footerSize == fileCount * FooterEntrySize);
        Files = ReadRange(start + _footerOffset, (int)footerSize).Chunk(FooterEntrySize).Select(ReadFile).ToArray();
        End = start + _footerOffset + footerSize;

        var blockMap = ReadContent(Files[^1]);
        BlockMap = BlockMap.Parse(blockMap);
        Ensure(ReadNumber(_header, ContentCountField, int.MaxValue) == fileCount - 1 &&
               _header.AsSpan().EndsWith(CryptographicOperations.HashData(BlockMap.HashAlgorithm, blockMap)));

        var manifestName = IsBundle ? BundleManifestName : ManifestName;
        var manifestId = BlockMap.FindId(manifestName);
        var manifest = Files.FirstOrDefault(f => f.Id == manifestId && !f.IsEncrypted)
                       ?? throw new InvalidDataException($"The file '{manifestName}' is missing in the package");
        Manifest = PackageXml.Parse(new MemoryStream(ReadContent(manifest)), manifestName);
        Packages = IsBundle ? ReadPackages() : [];
    }

    public bool IsBundle { get; }

    /// <summary>The files in the order of the footer. The last one is the block map.</summary>
    public IReadOnlyList<EncryptedPackageFile> Files { get; }

    public BlockMap BlockMap { get; }
    public XDocument Manifest { get; }

    /// <summary>The packages in a bundle in the order of their position. Packages which are stored next to the bundle are missing.</summary>
    public IReadOnlyList<EncryptedPackage> Packages { get; }

    /// <summary>The position in the file behind the footer.</summary>
    public long End { get; }

    public EncryptedPart Signature
    {
        get => ReadPart(SignatureField);
        set => SetPart(SignatureField, value);
    }

    /// <summary>
    /// The catalog of the executable files, which was created together with the package. Bundles have none.
    /// </summary>
    public EncryptedPart Catalog
    {
        get => ReadPart(CatalogField);
        set => SetPart(CatalogField, value);
    }

    /// <exception cref="InvalidDataException">The file is not an encrypted package or is damaged.</exception>
    public static EncryptedPackage Read(Stream file)
    {
        var package = new EncryptedPackage(file, 0);
        var position = package.End;
        foreach (var part in package.Packages.Append(package).SelectMany(p => new[] { p.Catalog, p.Signature }).Where(p => p.Exists))
        {
            Ensure(part.Offset == position);
            position = part.End;
        }

        Ensure(position == file.Length && !(package.IsBundle && package.Catalog.Exists));
        return package;
    }

    /// <summary>
    /// Compares the files with the block map, which contains the hashes of the encrypted data.
    /// </summary>
    public void EnsureContentIsUnchanged() =>
        BlockMap.EnsureContentIsUnchanged(Files.SkipLast(1).Where(f => !Packages.Any(p => p._start == f.Offset)), Open);

    /// <summary>
    /// Reads the content of the signature or the catalog.
    /// </summary>
    public byte[] ReadContent(EncryptedPart part) => ReadContent(new PackagePart(_file, part.Offset, part.StoredLength), part.IsCompressed);

    public byte[] ComputeHeaderDigest(HashAlgorithmName hashAlgorithm)
    {
        using var hash = IncrementalHash.CreateHash(hashAlgorithm);
        hash.AppendData(_header.AsSpan(..SignatureField));
        hash.AppendData(_header.AsSpan(ContentCountField..)); // behind the places of signature and catalog
        return hash.GetHashAndReset();
    }

    public byte[] ComputeFooterDigest(HashAlgorithmName hashAlgorithm) => ComputeRangeDigest(hashAlgorithm, _start + _footerOffset, End);

    public byte[] ComputeStoredBlockMapDigest(HashAlgorithmName hashAlgorithm) =>
        ComputeRangeDigest(hashAlgorithm, _start + Files[^1].Offset, _start + Files[^1].Offset + Files[^1].StoredLength);

    public byte[] ComputeBlockMapDigest(HashAlgorithmName hashAlgorithm) => CryptographicOperations.HashData(hashAlgorithm, ReadContent(Files[^1]));

    /// <summary>
    /// Computes the digest of everything between header and footer. Changed headers of packages in a bundle are taken into account.
    /// </summary>
    public byte[] ComputeContentDigest(HashAlgorithmName hashAlgorithm)
    {
        using var hash = IncrementalHash.CreateHash(hashAlgorithm);
        var position = _start + _header.Length;
        foreach (var package in Packages)
        {
            hash.AppendRange(_file, position, package._start);
            hash.AppendData(package._header);
            position = package._start + package._header.Length;
        }

        hash.AppendRange(_file, position, _start + _footerOffset);
        return hash.GetHashAndReset();
    }

    public void WriteHeader()
    {
        _file.Position = _start;
        _file.Write(_header);
    }

    private byte[] ComputeRangeDigest(HashAlgorithmName hashAlgorithm, long start, long end)
    {
        using var hash = IncrementalHash.CreateHash(hashAlgorithm);
        hash.AppendRange(_file, start, end);
        return hash.GetHashAndReset();
    }

    private EncryptedPackage[] ReadPackages() => Manifest.Root!.GetChildren("Packages").SelectMany(p => p.GetChildren("Package"))
        .Where(p => p.Attribute("Offset") != null)
        .Select(entry =>
        {
            var (offset, length) = (entry.GetNumber("Offset"), entry.GetNumber("Size"));
            if (!Files.Any(f => f.Offset == offset && f.Length == length && f.StoredLength == length))
            {
                throw new InvalidDataException($"The package '{entry.GetAttribute("FileName")}' is missing in the bundle");
            }

            var package = new EncryptedPackage(_file, _start + offset);
            Ensure(!package.IsBundle && package.End == _start + offset + length);
            return package;
        })
        .OrderBy(p => p._start)
        .ToArray();

    private EncryptedPackageFile ReadFile(byte[] entry)
    {
        Ensure(entry.AsSpan().StartsWith("EF"u8) && BinaryPrimitives.ReadUInt16LittleEndian(entry.AsSpan(2)) == FooterEntrySize);
        var key = BinaryPrimitives.ReadUInt16LittleEndian(entry.AsSpan(4));
        Ensure(key == NoKey || key < BinaryPrimitives.ReadUInt16LittleEndian(_header.AsSpan(KeyCountField)));
        var file = new EncryptedPackageFile(
            ReadNumber(entry, 8, long.MaxValue),
            key != NoKey,
            ReadCompression(entry.AsSpan(6)),
            ReadNumber(entry, 16, _footerOffset),
            ReadNumber(entry, 24, long.MaxValue),
            ReadNumber(entry, 32, _footerOffset));
        Ensure(file.Offset >= _header.Length && file.Offset + file.PaddedLength <= _footerOffset);
        return file;
    }

    private EncryptedPart ReadPart(int field)
    {
        var part = _header.AsSpan(field);
        var result = new EncryptedPart(
            ReadNumber(part, 0, _file.Length),
            ReadCompression(part[8..]),
            BinaryPrimitives.ReadUInt32LittleEndian(part[10..]),
            BinaryPrimitives.ReadUInt32LittleEndian(part[14..]));
        Ensure(result.Exists || result == default);
        return result;
    }

    private void SetPart(int field, EncryptedPart value)
    {
        var part = _header.AsSpan(field);
        BinaryPrimitives.WriteInt64LittleEndian(part, value.Offset);
        BinaryPrimitives.WriteUInt16LittleEndian(part[8..], value.IsCompressed ? (ushort)1 : (ushort)0);
        BinaryPrimitives.WriteUInt32LittleEndian(part[10..], value.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(part[14..], value.StoredLength);
    }

    /// <summary>
    /// Opens the data to which the hashes of the block map belong.
    /// </summary>
    private Stream Open(EncryptedPackageFile file)
    {
        var data = new PackagePartStream(new PackagePart(_file, _start + file.Offset, file.PaddedLength));
        return file.IsCompressed && !file.IsEncrypted ? new DeflateStream(data, CompressionMode.Decompress) : data;
    }

    private byte[] ReadContent(EncryptedPackageFile file) => ReadContent(new PackagePart(_file, _start + file.Offset, file.StoredLength), file.IsCompressed);

    private static byte[] ReadContent(PackagePart data, bool isCompressed)
    {
        using var stored = new PackagePartStream(data);
        using var content = new MemoryStream();
        if (isCompressed)
        {
            using var deflate = new DeflateStream(stored, CompressionMode.Decompress);
            deflate.CopyTo(content);
        }
        else
        {
            stored.CopyTo(content);
        }

        return content.ToArray();
    }

    private byte[] ReadRange(long offset, int length)
    {
        Ensure(offset + length <= _file.Length);
        return _file.ReadBytes(offset, length);
    }

    private static bool ReadCompression(ReadOnlySpan<byte> field) => BinaryPrimitives.ReadUInt16LittleEndian(field) switch
    {
        0 => false,
        1 => true,
        _ => throw new InvalidDataException("The compression method in the encrypted package is unknown")
    };

    private static long ReadNumber(ReadOnlySpan<byte> bytes, int field, long max)
    {
        var value = BinaryPrimitives.ReadInt64LittleEndian(bytes[field..]);
        Ensure(value >= 0 && value <= max);
        return value;
    }

    private static void Ensure(bool condition)
    {
        if (!condition)
        {
            throw new InvalidDataException("The encrypted package is damaged");
        }
    }
}
