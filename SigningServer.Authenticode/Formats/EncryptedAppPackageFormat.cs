using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Authenticode.AppPackages;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// Encrypted app packages and bundles: eappx and emsix (Docs/authenticode/app-package.md, Encrypted packages).
/// The signature is stored behind the package, the header refers to it.
/// </summary>
public sealed class EncryptedAppPackageFormat : IAuthenticodeFormat
{
    private const int Version = 0x01000000;

    private static readonly Guid PackageFormatId = new("CF78C6DE-64A2-4799-B506-89ADFF5D16D6");
    private static readonly Guid BundleFormatId = new("D1D04F0C-9ABA-430D-B0E4-D7E96ACCE66C");
    private static readonly CatalogFormat CatalogFormat = new();

    private static ReadOnlySpan<byte> SignatureHeader => "PKCX"u8;

    /// <inheritdoc />
    public bool IsSigned(Stream file)
    {
        var package = EncryptedPackage.Read(file);
        if (!package.Signature.Exists)
        {
            return false;
        }

        var signature = package.ReadContent(package.Signature).AsSpan();
        if (!signature.StartsWith(SignatureHeader))
        {
            return false;
        }

        var catalog = package.IsBundle ? file.ReadBytes(package.End, checked((int)(package.Signature.Offset - package.End)))
            : package.Catalog.Exists ? package.ReadContent(package.Catalog)
            : [];
        var content = SpcIndirectDataContent.FromSignature(signature[SignatureHeader.Length..]);
        return content.Digest.Span.SequenceEqual(ComputeDigests(package, content.HashAlgorithm, catalog));
    }

    /// <inheritdoc />
    /// <exception cref="InvalidDataException">
    /// The package is damaged, has another publisher than the certificate or was created with another hash algorithm.
    /// </exception>
    public async Task SignAsync(Stream file, AuthenticodeSigner signer, CancellationToken cancellationToken)
    {
        var bundle = EncryptedPackage.Read(file);
        EncryptedPackage[] packages = [.. bundle.Packages, bundle];
        foreach (var package in packages)
        {
            PackageRequirements.Ensure(package.Manifest, package.BlockMap, signer);
            package.EnsureContentIsUnchanged();
        }

        using var appended = new MemoryStream();
        foreach (var package in packages)
        {
            byte[] catalog = [];
            if (package.IsBundle)
            {
                catalog = appended.ToArray();
            }
            else if (package.Catalog.Exists)
            {
                catalog = await SignCatalogAsync(package.ReadContent(package.Catalog), signer, cancellationToken);
                package.Catalog = Append(catalog);
            }

            var content = new SpcIndirectDataContent(ObjectIdentifiers.SpcSipInfo, SpcSipInfo.Encode(Version, package.IsBundle ? BundleFormatId : PackageFormatId),
                signer.HashAlgorithm, ComputeDigests(package, signer.HashAlgorithm, catalog));
            var signature = await signer.SignAsync(content.ToSignedContent(), cancellationToken);
            package.Signature = Append([.. SignatureHeader, .. signature]);
        }

        Save(file, packages, appended);

        EncryptedPart Append(byte[] part) => AppendCompressed(appended, bundle.End, part);
    }

    /// <inheritdoc />
    /// <remarks>
    /// Catalogs of executable files are kept without signature, because they cannot be created again without the key of the package.
    /// </remarks>
    public void RemoveSignature(Stream file)
    {
        var bundle = EncryptedPackage.Read(file);
        EncryptedPackage[] packages = [.. bundle.Packages, bundle];
        if (!packages.Any(p => p.Signature.Exists))
        {
            return;
        }

        using var appended = new MemoryStream();
        foreach (var package in packages)
        {
            package.Signature = default;
            if (package.Catalog.Exists)
            {
                using var catalog = ToStream(package.ReadContent(package.Catalog));
                CatalogFormat.RemoveSignature(catalog);
                package.Catalog = AppendCompressed(appended, bundle.End, catalog.ToArray());
            }
        }

        Save(file, packages, appended);
    }

    private static async Task<byte[]> SignCatalogAsync(byte[] content, AuthenticodeSigner signer, CancellationToken cancellationToken)
    {
        using var catalog = ToStream(content);
        await CatalogFormat.SignAsync(catalog, signer, cancellationToken);
        return catalog.ToArray();
    }

    /// <param name="package">The package.</param>
    /// <param name="hashAlgorithm">The algorithm of the digests.</param>
    /// <param name="catalog">
    /// The catalog of a package. For a bundle, the stored catalogs and signatures of all its packages. Empty if there are none.
    /// </param>
    private static byte[] ComputeDigests(EncryptedPackage package, HashAlgorithmName hashAlgorithm, byte[] catalog)
    {
        using var digests = new MemoryStream();
        digests.Write("EAPX"u8);
        Add("AXEH"u8, package.ComputeHeaderDigest(hashAlgorithm));
        Add("AXEF"u8, package.ComputeFooterDigest(hashAlgorithm));
        Add("AXEB"u8, package.ComputeStoredBlockMapDigest(hashAlgorithm));
        Add("AXPC"u8, package.ComputeContentDigest(hashAlgorithm));
        Add("AXBM"u8, package.ComputeBlockMapDigest(hashAlgorithm));
        if (catalog.Length > 0)
        {
            Add("AXCI"u8, CryptographicOperations.HashData(hashAlgorithm, catalog));
        }

        return digests.ToArray();

        void Add(ReadOnlySpan<byte> tag, byte[] digest)
        {
            digests.Write(tag);
            digests.Write(digest);
        }
    }

    private static EncryptedPart AppendCompressed(MemoryStream appended, long start, byte[] content)
    {
        var offset = appended.Length;
        using (var deflate = new DeflateStream(appended, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(content);
        }

        return new EncryptedPart(start + offset, true, (uint)content.Length, (uint)(appended.Length - offset));
    }

    private static void Save(Stream file, EncryptedPackage[] packages, MemoryStream appended)
    {
        file.Position = packages[^1].End;
        appended.WriteTo(file);
        file.SetLength(file.Position);
        foreach (var package in packages)
        {
            package.WriteHeader();
        }
    }

    /// <summary>
    /// Creates a stream which can grow.
    /// </summary>
    private static MemoryStream ToStream(byte[] content)
    {
        var stream = new MemoryStream();
        stream.Write(content);
        return stream;
    }
}
