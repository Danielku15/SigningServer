using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;
using System.Xml.Linq;
using SigningServer.Authenticode.CompoundFiles;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// Describes everything in a signed file which has to be the same as in the file signed by Windows.
/// </summary>
/// <remarks>
/// For most formats this is the complete file. Where Windows compresses data or chooses another internal layout, the content is described instead:
/// <list type="bullet">
/// <item>msi: all streams and storages, but not their places in the file</item>
/// <item>msix: all files in the archive. Catalogs contain the current time and, from Windows, the name of the package. Digests which depend on compression or on a catalog are left out</item>
/// <item>emsix: everything, but catalogs and signatures without their compression. The digests of bundles which depend on it are left out</item>
/// </list>
/// </remarks>
internal static class Fingerprint
{
    public static string Create(string extension, byte[] file) => extension switch
    {
        "msi" => DescribeInstaller(file),
        "msix" or "appx" or "msixbundle" or "appxbundle" => DescribePackage(file),
        "emsix" or "eappx" or "emsixbundle" or "eappxbundle" => DescribeEncryptedPackage(file),
        _ => $"file: {Hash(file)}"
    };

    public static string Hash(ReadOnlySpan<byte> data) => Convert.ToHexString(SHA256.HashData(data));

    #region Installer Packages

    private static string DescribeInstaller(byte[] file)
    {
        var compoundFile = CompoundFile.Read(new MemoryStream(file));
        return string.Join('\n', Describe(compoundFile.Root, ""));

        IEnumerable<string> Describe(CompoundFileEntry storage, string path)
        {
            // The root storage has no name and no times of its own.
            var times = storage.IsRoot ? "" : Convert.ToHexString(storage.Times);
            return compoundFile.GetChildren(storage)
                .SelectMany(e => e.IsStorage ? Describe(e, $"{path}{e.Name}/") : [$"{Escape(path + e.Name)}: {Hash(compoundFile.ReadContent(e))}"])
                .Order(StringComparer.Ordinal)
                .Prepend($"{Escape(path)}: {Convert.ToHexString(storage.ClassId)} {Convert.ToHexString(storage.StateBits)} {times}");
        }

        static string Escape(string name) => Uri.EscapeDataString(name);
    }

    #endregion

    #region App Packages

    private static string DescribePackage(byte[] package)
    {
        using var archive = new ZipArchive(new MemoryStream(package));
        var isBundle = archive.GetEntry("AppxMetadata/AppxBundleManifest.xml") != null;
        return string.Join('\n', archive.Entries.Select(entry =>
        {
            using var stream = entry.Open();
            using var memory = new MemoryStream();
            stream.CopyTo(memory);
            var content = memory.ToArray();
            return entry.FullName + ": " + (entry.FullName switch
            {
                "[Content_Types].xml" => DescribeContentTypes(content),
                "AppxMetadata/CodeIntegrity.cat" => DescribeCatalog(content),
                "AppxSignature.p7x" => DescribeSignature(content, isBundle ? ["AXPC", "AXCD", "AXCT", "AXBM"] : ["AXPC", "AXCD", "AXCT", "AXCI"]),
                "AppxMetadata/AppxBundleManifest.xml" => DescribeBundleManifest(content),
                "AppxBlockMap.xml" when isBundle => "changed",
                _ when entry.FullName.EndsWith(".msix", StringComparison.Ordinal) => $"{{\n{DescribePackage(content)}\n}}",
                _ => Hash(content)
            });
        }));
    }

    private static string DescribeContentTypes(byte[] content) => string.Join(", ", XDocument.Load(new MemoryStream(content)).Root!.Elements()
        .Select(e => $"{e.Name.LocalName} {string.Join(' ', e.Attributes().Where(a => !a.IsNamespaceDeclaration).Select(a => a.Value).Order(StringComparer.Ordinal))}"));

    /// <summary>
    /// Positions and sizes of the packages depend on the compression.
    /// </summary>
    private static string DescribeBundleManifest(byte[] content) => string.Join(", ", XDocument.Load(new MemoryStream(content)).Root!.Descendants()
        .Select(e => $"{e.Name.LocalName} {string.Join(' ', e.Attributes().Where(a => !a.IsNamespaceDeclaration && a.Name.LocalName is not ("Offset" or "Size")).Select(a => $"{a.Name.LocalName}={a.Value}"))}"));

    private static string DescribeCatalog(byte[] catalog)
    {
        var signedData = Decode(catalog);
        var list = new AsnReader(signedData.ContentInfo.Content, AsnEncodingRules.DER).ReadSequence();
        list.ReadEncodedValue(); // type
        list.ReadEncodedValue(); // identifier
        list.ReadEncodedValue(); // time
        var members = new List<string> { Convert.ToHexString(list.ReadEncodedValue().Span) };
        var entries = list.ReadSequence();
        while (entries.HasData)
        {
            members.Add(Convert.ToHexString(entries.ReadEncodedValue().Span));
        }

        var attributes = list.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadSequence();
        while (attributes.HasData)
        {
            var attribute = attributes.ReadEncodedValue().Span;
            if (attribute.IndexOf(Encoding.BigEndianUnicode.GetBytes("PackageFullName")) < 0)
            {
                members.Add(Convert.ToHexString(attribute));
            }
        }

        // Windows lists equal files more than once.
        return $"{Hash(Encoding.ASCII.GetBytes(string.Join(',', members.Distinct())))} {DescribeSigner(signedData)}";
    }

    #endregion

    #region Encrypted App Packages

    private static string DescribeEncryptedPackage(byte[] file)
    {
        const int signatureField = 38;
        const int catalogField = 56;
        var end = (int)(BitConverter.ToInt64(file, 14) + BitConverter.ToInt64(file, 22));
        var isBundle = file.AsSpan().StartsWith("EXBH"u8);
        var starts = new List<int>();
        for (var entry = (int)BitConverter.ToInt64(file, 14); isBundle && entry < end; entry += 40)
        {
            var start = (int)BitConverter.ToInt64(file, entry + 16);
            if (file.AsSpan(start).StartsWith("EXPH"u8))
            {
                starts.Add(start);
            }
        }

        starts.Add(0);
        var content = file[..end];
        starts.ForEach(start => content.AsSpan(start + signatureField, 36).Clear());
        var lines = new List<string> { $"content: {Hash(content)}" };
        var position = end;
        foreach (var start in starts)
        {
            lines.Add($"catalog at {start}: {ReadPart(start + catalogField) switch { null => "none", var c => Hash(c) }}");
            lines.Add($"signature at {start}: {ReadPart(start + signatureField) switch
            {
                null => "none",
                var s when isBundle && start == 0 => DescribeSignature(s, ["AXPC", "AXCI"]),
                var s => Hash(s)
            }}");
        }

        lines.Add(position == file.Length ? "complete" : "other data at the end");
        return string.Join('\n', lines);

        byte[]? ReadPart(int field)
        {
            var offset = (int)BitConverter.ToInt64(file, field);
            if (offset == 0)
            {
                return null;
            }

            var length = BitConverter.ToInt32(file, field + 14);
            if (offset != position || BitConverter.ToInt16(file, field + 8) != 1)
            {
                throw new InvalidDataException("The parts behind the package do not follow each other or are not compressed");
            }

            position += length;
            using var deflate = new DeflateStream(new MemoryStream(file, offset, length), CompressionMode.Decompress);
            using var part = new MemoryStream();
            deflate.CopyTo(part);
            return part.Length == BitConverter.ToInt32(file, field + 10) ? part.ToArray() : throw new InvalidDataException("The size of a part is wrong");
        }
    }

    #endregion

    #region Signatures

    /// <summary>
    /// Describes the signature of a package without the values of some digests.
    /// </summary>
    private static string DescribeSignature(byte[] signature, string[] ignoredDigests)
    {
        var signedData = Decode(signature[4..]);
        signedData.CheckSignature(verifySignatureOnly: true);
        var content = new AsnReader(signedData.ContentInfo.Content, AsnEncodingRules.DER).ReadSequence();
        var type = Convert.ToHexString(content.ReadEncodedValue().Span);
        var digest = content.ReadSequence();
        var algorithm = HashAlgorithmName.FromOid(digest.ReadSequence().ReadObjectIdentifier());
        var digests = digest.ReadOctetString();
        var size = 4 + CryptographicOperations.HashData(algorithm, []).Length;
        var values = digests[4..].Chunk(size).Select(d => (Tag: Encoding.ASCII.GetString(d, 0, 4), Value: Convert.ToHexString(d.AsSpan(4))))
            .Select(d => ignoredDigests.Contains(d.Tag) ? d.Tag : $"{d.Tag}={d.Value}");
        return $"{Encoding.ASCII.GetString(signature, 0, 4)} {type} {algorithm} {Encoding.ASCII.GetString(digests, 0, 4)} {string.Join(' ', values)} {DescribeSigner(signedData)}";
    }

    private static string DescribeSigner(SignedCms signedData)
    {
        var signer = signedData.SignerInfos[0];
        var certificates = signedData.Certificates.Select(c => c.Thumbprint).Order(StringComparer.Ordinal);
        var attributes = signer.SignedAttributes.Cast<CryptographicAttributeObject>().Concat(signer.UnsignedAttributes.Cast<CryptographicAttributeObject>());
        return $"{signer.DigestAlgorithm.Value} {signer.SignatureAlgorithm.Value} {string.Join(' ', attributes.Select(a => a.Oid.Value))} {string.Join(' ', certificates)}";
    }

    private static SignedCms Decode(byte[] signature)
    {
        var signedData = new SignedCms();
        signedData.Decode(signature);
        return signedData;
    }

    #endregion
}
