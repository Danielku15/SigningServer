using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace SigningServer.Authenticode.Tests;

/// <summary>
/// Builds unsigned encrypted packages and bundles. The content of encrypted files is random, because no signer can read it.
/// </summary>
internal sealed class TestEncryptedPackage
{
    private const int DescriptorsSize = 36;
    private const int PaddedBlock = 512;

    private static readonly Dictionary<HashAlgorithmName, string> HashMethods = new()
    {
        [HashAlgorithmName.SHA256] = "http://www.w3.org/2001/04/xmlenc#sha256",
        [HashAlgorithmName.SHA384] = "http://www.w3.org/2001/04/xmldsig-more#sha384",
        [HashAlgorithmName.SHA512] = "http://www.w3.org/2001/04/xmlenc#sha512"
    };

    public string Publisher { get; init; } = TestCertificates.Rsa.Subject;
    public HashAlgorithmName HashAlgorithm { get; init; } = HashAlgorithmName.SHA256;

    /// <summary>The lengths of the encrypted files.</summary>
    public int[] Files { get; init; } = [70000, 23, 0];

    /// <summary>The catalog of the executable files without signature.</summary>
    public byte[]? Catalog { get; init; }

    /// <summary>The packages in a bundle. Packages without content are not part of the bundle.</summary>
    public TestEncryptedPackage?[]? Packages { get; init; }

    public byte[] ToArray()
    {
        var packages = (Packages ?? []).Select(p => p?.CreatePackage()).ToArray();
        var file = CreatePackage(packages);
        var headerSize = BitConverter.ToInt32(file, 4);

        // The catalogs follow behind the footer of the outermost package. The positions are absolute.
        var result = new List<byte>(file);
        var start = headerSize;
        foreach (var (package, content) in (Packages ?? []).Zip(packages).Where(p => p.First != null))
        {
            AddCatalog(package!, start);
            start += content!.Length;
        }

        AddCatalog(this, 0);
        return [.. result];

        void AddCatalog(TestEncryptedPackage package, int packageStart)
        {
            if (package.Catalog != null)
            {
                var stored = Compress(package.Catalog);
                byte[] descriptor = [.. BitConverter.GetBytes((long)result.Count), 1, 0, .. BitConverter.GetBytes(package.Catalog.Length), .. BitConverter.GetBytes(stored.Length)];
                for (var i = 0; i < descriptor.Length; i++)
                {
                    result[packageStart + 56 + i] = descriptor[i];
                }

                result.AddRange(stored);
            }
        }
    }

    public static byte[] Compress(byte[] content)
    {
        using var stream = new MemoryStream();
        using (var deflate = new DeflateStream(stream, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(content);
        }

        return stream.ToArray();
    }

    private byte[] CreatePackage(byte[]?[]? packages = null)
    {
        var isBundle = Packages != null;
        var headerSize = CreateHeader([], 0, 0).Length;
        var body = new List<byte>();
        var footer = new List<byte>();
        var blockMap = new StringBuilder();
        var id = 0L;

        foreach (var package in (packages ?? []).OfType<byte[]>())
        {
            AddFile(package, package.Length, 0, false);
        }

        var offsets = GetOffsets(headerSize, packages ?? []);
        var manifest = Encoding.UTF8.GetBytes(isBundle
            ? $"""
               <Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle"><Identity Name="Test" Publisher="{Publisher}" Version="1.0.0.0"/><Packages>
               {string.Concat(packages!.Zip(offsets, (p, offset) => $"""<Package FileName="a.msix"{(p == null ? "" : $" Offset=\"{offset}\" Size=\"{p.Length}\"")}/>"""))}
               </Packages></Bundle>
               """
            : $"""<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Identity Name="Test" Publisher="{Publisher}" Version="1.0.0.0"/></Package>""");
        AddToBlockMap(isBundle ? "AppxMetadata\\AppxBundleManifest.xml" : "AppxManifest.xml", manifest.Length, manifest);
        AddFile(Compress(manifest), manifest.Length, 0xFFFF, true);
        foreach (var length in isBundle ? [] : Files)
        {
            var encrypted = RandomNumberGenerator.GetBytes((length + PaddedBlock - 1) / PaddedBlock * PaddedBlock);
            AddToBlockMap($"file{id}.bin", length, encrypted);
            AddFile(encrypted, length, 0, false, length);
        }

        var map = Encoding.UTF8.GetBytes(
            $"""
             <b:BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" xmlns:b="http://schemas.microsoft.com/appx/2015/blockmap" HashMethod="{HashMethods[HashAlgorithm]}">{blockMap}</b:BlockMap>
             """);
        AddFile(Compress(map), map.Length, 0xFFFF, true);
        return [.. CreateHeader(map, headerSize + body.Count, (int)id), .. body, .. footer];

        void AddFile(byte[] stored, int length, ushort key, bool isCompressed, int? storedLength = null)
        {
            footer.AddRange([.. "EF"u8, 40, 0, .. BitConverter.GetBytes(key), .. BitConverter.GetBytes(isCompressed ? (ushort)1 : (ushort)0), .. BitConverter.GetBytes(id++),
                .. BitConverter.GetBytes((long)headerSize + body.Count), .. BitConverter.GetBytes((long)length), .. BitConverter.GetBytes((long)(storedLength ?? stored.Length))]);
            body.AddRange(stored);
        }

        void AddToBlockMap(string name, int length, byte[] hashed) => blockMap.Append(
            $"""<b:File Name="{name}" Id="{id}" Size="{length}">{string.Concat(hashed.Chunk(65536).Select(b => $"""<Block Hash="{Convert.ToBase64String(Hash(b))}"/>"""))}</b:File>""");
    }

    private static List<long> GetOffsets(long headerSize, byte[]?[] packages)
    {
        var offsets = new List<long>();
        foreach (var package in packages)
        {
            offsets.Add(headerSize);
            headerSize += package?.Length ?? 0;
        }

        return offsets;
    }

    private byte[] CreateHeader(byte[] blockMap, long footerOffset, int fileCount)
    {
        byte[] afterSize =
        [
            0, 0, 0, 0, 1, 0, .. BitConverter.GetBytes(footerOffset), .. BitConverter.GetBytes(fileCount * 40L), .. BitConverter.GetBytes((long)fileCount),
            .. new byte[DescriptorsSize],
            .. BitConverter.GetBytes(fileCount - 1L), .. BitConverter.GetBytes(32), 1, 0, .. new byte[32], // one key
            4, 0, .. Text("Test"), .. Text("XTS-AES"), 0, 0, .. Text(HashMethods[HashAlgorithm]),
            .. BitConverter.GetBytes((ushort)Hash([]).Length), .. Hash(blockMap)
        ];
        return [.. Packages == null ? "EXPH"u8 : "EXBH"u8, .. BitConverter.GetBytes(afterSize.Length + 8), .. afterSize];

        static byte[] Text(string value) => [.. BitConverter.GetBytes((ushort)(value.Length * 2)), .. Encoding.Unicode.GetBytes(value)];
    }

    private byte[] Hash(byte[] data) => CryptographicOperations.HashData(HashAlgorithm, data);
}
