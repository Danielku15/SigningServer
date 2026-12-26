using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Xml.Linq;

namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// The list of all files of a package with the hashes of their blocks.
/// </summary>
internal sealed class BlockMap
{
    public const string FileName = "AppxBlockMap.xml";

    private const int BlockSize = 65536;

    private static readonly Dictionary<string, HashAlgorithmName> HashMethods = new()
    {
        ["http://www.w3.org/2001/04/xmlenc#sha256"] = HashAlgorithmName.SHA256,
        ["http://www.w3.org/2001/04/xmldsig-more#sha384"] = HashAlgorithmName.SHA384,
        ["http://www.w3.org/2001/04/xmlenc#sha512"] = HashAlgorithmName.SHA512
    };

    private readonly XDocument _document;

    private BlockMap(XDocument document)
    {
        _document = document;
        var method = document.Root!.GetAttribute("HashMethod");
        HashAlgorithm = HashMethods.TryGetValue(method, out var algorithm)
            ? algorithm
            : throw new InvalidDataException($"The hash algorithm '{method}' of the package is not supported");
    }

    public HashAlgorithmName HashAlgorithm { get; }

    public static BlockMap Read(PackageArchive package) => new(PackageXml.Load(package, FileName));

    public static BlockMap Parse(byte[] content) => new(PackageXml.Parse(new MemoryStream(content), FileName));

    /// <summary>
    /// Gets the number of a file in an encrypted package, or null if the file is not listed.
    /// </summary>
    public long? FindId(string name) => _document.Root!.GetChildren("File")
        .FirstOrDefault(f => f.GetAttribute("Name").Equals(name, StringComparison.OrdinalIgnoreCase))?.GetNumber("Id");

    /// <summary>
    /// Compares the files with their hashes. Windows refuses to sign packages with differences.
    /// </summary>
    /// <param name="files">The files which have to be in the block map.</param>
    public void EnsureContentIsUnchanged(IEnumerable<PackageFile> files) =>
        EnsureContentIsUnchanged("Name", files, f => ToBlockMapName(f.Name), f => f.Length, f => f.Open());

    /// <summary>
    /// Compares the files of an encrypted package with their hashes.
    /// </summary>
    /// <param name="files">The files which have to be in the block map.</param>
    /// <param name="open">Opens the data of a file in the form for which the hashes were created.</param>
    public void EnsureContentIsUnchanged(IEnumerable<EncryptedPackageFile> files, Func<EncryptedPackageFile, Stream> open) =>
        EnsureContentIsUnchanged("Id", files, f => f.Id.ToString(CultureInfo.InvariantCulture), f => f.Length, open);

    private void EnsureContentIsUnchanged<T>(string keyAttribute, IEnumerable<T> files, Func<T, string> getKey, Func<T, long> getLength, Func<T, Stream> open)
    {
        var entries = _document.Root!.GetChildren("File").ToDictionary(f => f.GetAttribute(keyAttribute), StringComparer.OrdinalIgnoreCase);
        foreach (var file in files)
        {
            var key = getKey(file);
            if (!entries.Remove(key, out var entry) || !HasContent(entry, getLength(file), () => open(file)))
            {
                throw new InvalidDataException($"The file '{entry?.GetAttribute("Name") ?? key}' of the package does not match the block map");
            }
        }

        if (entries.Count > 0)
        {
            throw new InvalidDataException($"The file '{entries.Values.First().GetAttribute("Name")}' of the block map is missing in the package");
        }
    }

    /// <summary>
    /// Replaces the entry of an uncompressed file.
    /// </summary>
    public void Update(PackageFile file, byte[] content)
    {
        var entry = _document.Root!.GetChildren("File").Single(f => f.GetAttribute("Name").Equals(ToBlockMapName(file.Name), StringComparison.OrdinalIgnoreCase));
        entry.SetAttributeValue("Size", content.Length);
        entry.SetAttributeValue("LfhSize", file.Record[0].Length);
        entry.ReplaceNodes(content.Chunk(BlockSize).Select(block =>
            new XElement(entry.Name.Namespace + "Block", new XAttribute("Hash", ComputeHash(block)))));
    }

    public byte[] Encode() => PackageXml.Encode(_document);

    private bool HasContent(XElement entry, long length, Func<Stream> open)
    {
        if (entry.GetNumber("Size") != length)
        {
            return false;
        }

        using var content = open();
        var buffer = new byte[BlockSize];
        foreach (var block in entry.Elements().Where(e => e.Name.LocalName == "Block")) // the namespace can be another one than that of the file
        {
            var count = content.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            if (block.GetAttribute("Hash") != ComputeHash(buffer.AsSpan(0, count)))
            {
                return false;
            }
        }

        return content.ReadAtLeast(buffer, 1, throwOnEndOfStream: false) == 0;
    }

    private string ComputeHash(ReadOnlySpan<byte> block) => Convert.ToBase64String(CryptographicOperations.HashData(HashAlgorithm, block));

    /// <summary>
    /// Converts the percent-encoded name in the archive.
    /// </summary>
    private static string ToBlockMapName(string name) => Uri.UnescapeDataString(name).Replace('/', '\\');
}
