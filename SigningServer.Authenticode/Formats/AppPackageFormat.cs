using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using SigningServer.Authenticode.AppPackages;
using SigningServer.Authenticode.Catalogs;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// App packages and bundles of them: appx and msix (Docs/authenticode/app-package.md). The signature is the last file.
/// </summary>
public sealed class AppPackageFormat : IAuthenticodeFormat
{
    private const string SignatureFile = "AppxSignature.p7x";
    private const string CatalogFile = "AppxMetadata/CodeIntegrity.cat";
    private const string ContentTypesFile = "[Content_Types].xml";
    private const string ManifestFile = "AppxManifest.xml";
    private const string BundleManifestFile = "AppxMetadata/AppxBundleManifest.xml";
    private const string SignatureContentType = "application/vnd.ms-appx.signature";
    private const string CatalogContentType = "application/vnd.ms-pkiseccat";
    private const int Version = 0x01010000;

    private static readonly Guid PackageFormatId = new("0AC5DF4B-CE07-4DE2-B76E-23C839A09FD1");
    private static readonly Guid BundleFormatId = new("0F5F58B3-AADE-4B9A-A434-95742D92ECEB");

    private static ReadOnlySpan<byte> SignatureHeader => "PKCX"u8;

    /// <inheritdoc />
    public bool IsSigned(Stream file)
    {
        var package = PackageArchive.Read(file);
        if (package.Find(SignatureFile) is not { } signatureFile || !package.HasNormalizedDirectory)
        {
            return false;
        }

        var signature = signatureFile.ReadContent().AsSpan();
        if (!signature.StartsWith(SignatureHeader))
        {
            return false;
        }

        var content = SpcIndirectDataContent.FromSignature(signature[SignatureHeader.Length..]);
        package.Remove(SignatureFile);
        return content.Digest.Span.SequenceEqual(ComputeDigests(package, content.HashAlgorithm));
    }

    /// <inheritdoc />
    /// <exception cref="InvalidDataException">
    /// The package is damaged, has another publisher than the certificate or was created with another hash algorithm.
    /// </exception>
    public async Task SignAsync(Stream file, AuthenticodeSigner signer, CancellationToken cancellationToken)
    {
        var package = PackageArchive.Read(file);
        var isBundle = package.Find(BundleManifestFile) != null;
        var manifest = PackageXml.Load(package, isBundle ? BundleManifestFile : ManifestFile);
        EnsurePublisherIsSubject(manifest, signer.Certificate);
        var blockMap = BlockMap.Read(package);
        if (blockMap.HashAlgorithm != signer.HashAlgorithm)
        {
            throw new InvalidDataException(
                $"The package was created with {blockMap.HashAlgorithm} and cannot be signed with {signer.HashAlgorithm}");
        }

        blockMap.EnsureContentIsUnchanged(package.Files.Where(f =>
            f.Name is not (BlockMap.FileName or ContentTypesFile or SignatureFile or CatalogFile) &&
            (!isBundle || f.Name == BundleManifestFile)));

        var contentTypes = PackageXml.Load(package, ContentTypesFile);
        RemoveSignatureFiles(package, contentTypes);
        using var bundledPackages = new BundledPackages(package, manifest);
        byte[]? catalog = null;
        if (isBundle)
        {
            await bundledPackages.UpdateAsync(content => SignAsync(content, signer, cancellationToken));
            bundledPackages.UpdateManifest(BundleManifestFile, blockMap);
        }
        else
        {
            catalog = await CreateCatalogAsync(package, signer, cancellationToken);
        }

        AddContentType(contentTypes, SignatureFile, SignatureContentType);
        if (catalog != null)
        {
            AddContentType(contentTypes, CatalogFile, CatalogContentType);
        }

        ReplaceContentTypes(package, contentTypes);
        if (catalog != null)
        {
            package.Add(CatalogFile, catalog);
        }

        var content = new SpcIndirectDataContent(ObjectIdentifiers.SpcSipInfo, SpcSipInfo.Encode(Version, isBundle ? BundleFormatId : PackageFormatId),
            signer.HashAlgorithm, ComputeDigests(package, signer.HashAlgorithm));
        var signature = await signer.SignAsync(content.ToSignedContent(), cancellationToken);
        package.Add(SignatureFile, [.. SignatureHeader, .. signature]);
        package.Save();
    }

    /// <inheritdoc />
    public void RemoveSignature(Stream file)
    {
        var package = PackageArchive.Read(file);
        if (package.Find(SignatureFile) != null)
        {
            var contentTypes = PackageXml.Load(package, ContentTypesFile);
            RemoveSignatureFiles(package, contentTypes);
            ReplaceContentTypes(package, contentTypes);
            package.Save();
        }
    }

    /// <summary>
    /// Windows only installs packages whose publisher is exactly the subject of the certificate.
    /// </summary>
    private static void EnsurePublisherIsSubject(XDocument manifest, X509Certificate2 certificate)
    {
        var publisher = manifest.Root!.GetChildren("Identity").FirstOrDefault()?.GetAttribute("Publisher");
        if (publisher != certificate.Subject)
        {
            throw new InvalidDataException(
                $"The publisher of the package is '{publisher}', but it has to be the subject of the certificate '{certificate.Subject}'");
        }
    }

    private static void RemoveSignatureFiles(PackageArchive package, XDocument contentTypes)
    {
        package.Remove(SignatureFile);
        package.Remove(CatalogFile);
        foreach (var type in contentTypes.Root!.GetChildren("Override")
                     .Where(o => o.GetAttribute("PartName") is "/" + SignatureFile or "/" + CatalogFile))
        {
            type.Remove();
        }
    }

    private static void ReplaceContentTypes(PackageArchive package, XDocument contentTypes)
    {
        package.Remove(ContentTypesFile);
        package.Add(ContentTypesFile, PackageXml.Encode(contentTypes));
    }

    private static void AddContentType(XDocument contentTypes, string fileName, string contentType)
    {
        var root = contentTypes.Root!;
        root.Add(new XElement(root.Name.Namespace + "Override", new XAttribute("PartName", "/" + fileName), new XAttribute("ContentType", contentType)));
    }

    /// <summary>
    /// Creates the signed catalog of all PE images in the package, or null if there are none.
    /// </summary>
    private static async Task<byte[]?> CreateCatalogAsync(PackageArchive package, AuthenticodeSigner signer, CancellationToken cancellationToken)
    {
        var catalog = new CatalogBuilder();
        foreach (var file in package.Files.Where(HasExecutableHeader))
        {
            using var image = new MemoryStream(file.ReadContent());
            try
            {
                catalog.AddImage(image);
            }
            catch (InvalidDataException)
            {
                // The file only starts like an executable.
            }
        }

        if (catalog.IsEmpty)
        {
            return null;
        }

        catalog.AddAttribute("OSAttr", "2:6.2"); // Windows 8, the first version with app packages
        return await signer.SignAsync(catalog.Build(DateTimeOffset.UtcNow), cancellationToken);
    }

    private static bool HasExecutableHeader(PackageFile file)
    {
        using var content = file.Open();
        var start = new byte[2];
        return content.ReadAtLeast(start, start.Length, throwOnEndOfStream: false) == start.Length && start.AsSpan().SequenceEqual("MZ"u8);
    }

    /// <summary>
    /// Computes the digests of all parts of the package without its signature.
    /// </summary>
    private static byte[] ComputeDigests(PackageArchive package, HashAlgorithmName hashAlgorithm)
    {
        using var records = IncrementalHash.CreateHash(hashAlgorithm);
        package.ReadRecords(records.AppendData);

        using var digests = new MemoryStream();
        digests.Write("APPX"u8);
        Add("AXPC"u8, records.GetHashAndReset());
        Add("AXCD"u8, CryptographicOperations.HashData(hashAlgorithm, package.EncodeDirectory()));
        AddFile("AXCT"u8, ContentTypesFile);
        AddFile("AXBM"u8, BlockMap.FileName);
        AddFile("AXCI"u8, CatalogFile);
        return digests.ToArray();

        void AddFile(ReadOnlySpan<byte> tag, string name)
        {
            if (package.Find(name) is { } file)
            {
                Add(tag, CryptographicOperations.HashData(hashAlgorithm, file.ReadContent()));
            }
        }

        void Add(ReadOnlySpan<byte> tag, byte[] digest)
        {
            digests.Write(tag);
            digests.Write(digest);
        }
    }
}
