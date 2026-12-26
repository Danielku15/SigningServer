using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace SigningServer.Authenticode.Tests;

/// <summary>
/// Builds unsigned app packages and bundles.
/// </summary>
internal sealed class TestPackage
{
    public const string BlockMap = "AppxBlockMap.xml";
    public const string ContentTypes = "[Content_Types].xml";
    public const string Manifest = "AppxManifest.xml";
    public const string BundleManifest = "AppxMetadata/AppxBundleManifest.xml";

    private static readonly Dictionary<HashAlgorithmName, string> HashMethods = new()
    {
        [HashAlgorithmName.SHA256] = "http://www.w3.org/2001/04/xmlenc#sha256",
        [HashAlgorithmName.SHA384] = "http://www.w3.org/2001/04/xmldsig-more#sha384",
        [HashAlgorithmName.SHA512] = "http://www.w3.org/2001/04/xmlenc#sha512"
    };

    public string Publisher { get; init; } = TestCertificates.Rsa.Subject;
    public HashAlgorithmName HashAlgorithm { get; init; } = HashAlgorithmName.SHA256;

    /// <summary>The files of the app. The names are percent-encoded.</summary>
    public (string Name, byte[] Content)[] Files { get; init; } = [("Data/big%20file.txt", CreateContent(70000)), ("empty.txt", [])];

    /// <summary>The packages in a bundle. Packages without content are not part of the bundle.</summary>
    public (string Name, byte[]? Content)[]? Packages { get; init; }

    /// <summary>Changes the files after the block map was created.</summary>
    public Func<(string Name, byte[] Content)[], IEnumerable<(string Name, byte[] Content)>> Change { get; init; } = files => files;

    public static byte[] CreateContent(int length) => Enumerable.Range(0, length).Select(i => (byte)(i % 100 + i / 1000)).ToArray();

    public byte[] ToArray()
    {
        var manifestName = Packages == null ? Manifest : BundleManifest;
        (string Name, byte[] Content) manifest = (manifestName, Encoding.UTF8.GetBytes(CreateManifest()));
        (string, byte[])[] files = Packages == null
            ? [.. Files, manifest]
            : [.. Packages.Where(p => p.Content != null).Select(p => (p.Name, p.Content!)), manifest];
        var blockMap = CreateBlockMap(Packages == null ? files : [manifest]);
        return CreateArchive([.. Change(files), (BlockMap, Encoding.UTF8.GetBytes(blockMap)), (ContentTypes, """
            <?xml version="1.0" encoding="UTF-8"?>
            <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/vnd.ms-appx.manifest+xml" /></Types>
            """u8.ToArray())]);
    }

    public static byte[] CreateArchive(IEnumerable<(string Name, byte[] Content)> files)
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in files)
            {
                var isPackage = name.EndsWith(".msix", StringComparison.Ordinal);
                using var entry = archive.CreateEntry(name, isPackage ? CompressionLevel.NoCompression : CompressionLevel.Optimal).Open();
                entry.Write(content);
            }
        }

        return stream.ToArray();
    }

    private string CreateManifest() => Packages == null
        ? $"""<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Identity Name="Test" Publisher="{Publisher}" Version="1.0.0.0"/></Package>"""
        : $"""
           <Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle"><Identity Name="Test" Publisher="{Publisher}" Version="1.0.0.0"/><Packages>
           {string.Concat(Packages.Select(p => $"""<Package FileName="{p.Name}" Size="1"{(p.Content == null ? "" : " Offset=\"1\"")}/>"""))}
           </Packages></Bundle>
           """;

    private string CreateBlockMap(IEnumerable<(string Name, byte[] Content)> files)
    {
        var entries = files.Select(f =>
        {
            var blocks = f.Content.Chunk(65536).Select(b => $"""<Block Hash="{Convert.ToBase64String(CryptographicOperations.HashData(HashAlgorithm, b))}"/>""");
            return $"""<File Name="{Uri.UnescapeDataString(f.Name).Replace('/', '\\')}" Size="{f.Content.Length}" LfhSize="{30 + f.Name.Length}">{string.Concat(blocks)}</File>""";
        });
        return $"""<BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" HashMethod="{HashMethods[HashAlgorithm]}">{string.Concat(entries)}</BlockMap>""";
    }
}
