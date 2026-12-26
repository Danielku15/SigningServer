using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Authenticode.CompoundFiles;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// Windows Installer packages (Docs/authenticode/installer.md). The signature is a stream of the compound file.
/// </summary>
public sealed class InstallerFormat : IAuthenticodeFormat
{
    private const string SignatureStream = "\u0005DigitalSignature";

    /// <summary>
    /// The stream with a digest of names, sizes, times and other properties, which the digest of the contents does not cover.
    /// </summary>
    private const string PropertiesDigestStream = "\u0005MsiDigitalSignatureEx";

    /// <summary>
    /// The first version whose signatures require the digest of the properties.
    /// </summary>
    private const int VersionWithPropertiesDigest = 2;

    private static readonly Guid FormatId = new("000C10F1-0000-0000-C000-000000000046");

    /// <inheritdoc />
    public bool IsSigned(Stream file)
    {
        var package = Read(file);
        if (package.FindStream(SignatureStream) is not { } signature || !package.HasExactLength || !package.HasConsistentHeader)
        {
            return false;
        }

        var content = SpcIndirectDataContent.FromSignature(package.ReadContent(signature));
        if (content.DataType != ObjectIdentifiers.SpcSipInfo ||
            !content.Digest.Span.SequenceEqual(ComputeContentDigest(package, content.HashAlgorithm)))
        {
            return false;
        }

        return SpcSipInfo.ReadVersion(content.Data) < VersionWithPropertiesDigest ||
               package.FindStream(PropertiesDigestStream) is { } propertiesDigest &&
               package.ReadContent(propertiesDigest).AsSpan().SequenceEqual(ComputePropertiesDigest(package, content.HashAlgorithm));
    }

    /// <inheritdoc />
    public async Task SignAsync(Stream file, AuthenticodeSigner signer, CancellationToken cancellationToken)
    {
        var package = Read(file);
        EnsureStoragesAreNotEmpty(package, package.Root);

        package.SetStream(PropertiesDigestStream, ComputePropertiesDigest(package, signer.HashAlgorithm));
        var content = new SpcIndirectDataContent(ObjectIdentifiers.SpcSipInfo, SpcSipInfo.Encode(VersionWithPropertiesDigest, FormatId),
            signer.HashAlgorithm, ComputeContentDigest(package, signer.HashAlgorithm));
        package.SetStream(SignatureStream, await signer.SignAsync(content.ToSignedContent(), cancellationToken));
        package.Save();
    }

    /// <inheritdoc />
    public void RemoveSignature(Stream file)
    {
        var package = Read(file);
        if (package.FindStream(SignatureStream) != null || package.FindStream(PropertiesDigestStream) != null)
        {
            package.RemoveStream(SignatureStream);
            package.RemoveStream(PropertiesDigestStream);
            package.Save();
        }
    }

    private static CompoundFile Read(Stream file)
    {
        var package = CompoundFile.Read(file);

        // Packages, patches, transforms and merge modules have the class ids 000C1080-... to 000C1086-...
        var classId = package.Root.ClassId.ToArray();
        if (classId[0] is < 0x80 or > 0x86 || !classId.AsSpan(1).SequenceEqual(FormatId.ToByteArray().AsSpan(1)))
        {
            throw new InvalidDataException("The file is not a Windows Installer package");
        }

        return package;
    }

    /// <summary>
    /// Windows can neither sign nor verify packages with empty storages.
    /// </summary>
    private static void EnsureStoragesAreNotEmpty(CompoundFile package, CompoundFileEntry storage)
    {
        var children = package.GetChildren(storage);
        if (children.Count == 0)
        {
            throw new InvalidDataException($"The package cannot be signed because the storage '{storage.Name}' is empty");
        }

        foreach (var child in children.Where(c => c.IsStorage))
        {
            EnsureStoragesAreNotEmpty(package, child);
        }
    }

    private static byte[] ComputeContentDigest(CompoundFile package, HashAlgorithmName hashAlgorithm)
    {
        using var hash = IncrementalHash.CreateHash(hashAlgorithm);
        AppendStorage(package.Root);
        return hash.GetHashAndReset();

        void AppendStorage(CompoundFileEntry storage)
        {
            foreach (var child in GetSortedChildren(package, storage))
            {
                if (child.IsStorage)
                {
                    AppendStorage(child);
                }
                else if (!storage.IsRoot || child.Name != SignatureStream)
                {
                    package.ReadContent(child, hash.AppendData);
                }
            }

            hash.AppendData(storage.ClassId);
        }
    }

    private static byte[] ComputePropertiesDigest(CompoundFile package, HashAlgorithmName hashAlgorithm)
    {
        using var hash = IncrementalHash.CreateHash(hashAlgorithm);
        AppendStorage(package.Root);
        return hash.GetHashAndReset();

        void AppendStorage(CompoundFileEntry storage)
        {
            hash.AppendData(storage.ClassId);
            hash.AppendData(storage.StateBits);
            if (!storage.IsRoot)
            {
                hash.AppendData(storage.Times);
            }

            foreach (var child in GetSortedChildren(package, storage))
            {
                if (storage.IsRoot && child.Name is SignatureStream or PropertiesDigestStream)
                {
                    continue;
                }

                hash.AppendData(child.NameBytes);
                if (child.IsStorage)
                {
                    AppendStorage(child);
                }
                else
                {
                    hash.AppendData(child.LengthBytes);
                    hash.AppendData(child.Times);
                }
            }
        }
    }

    /// <summary>
    /// Sorts by the bytes of the UTF-16LE names. This is neither the order in the file nor the one of the characters.
    /// </summary>
    private static IEnumerable<CompoundFileEntry> GetSortedChildren(CompoundFile package, CompoundFileEntry storage) =>
        package.GetChildren(storage).Order(Comparer<CompoundFileEntry>.Create((a, b) => a.NameBytes.SequenceCompareTo(b.NameBytes)));
}
