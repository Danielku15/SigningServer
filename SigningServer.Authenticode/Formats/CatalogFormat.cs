using System;
using System.Formats.Asn1;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// Security catalogs (Docs/authenticode/catalog.md). The complete file is a signature whose content is the list of files.
/// </summary>
public sealed class CatalogFormat : IAuthenticodeFormat
{
    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0);

    /// <inheritdoc />
    public bool IsSigned(Stream file)
    {
        var catalog = Read(file);
        if (catalog.SignerInfos.Count == 0 || HasDataBehindCatalog(file))
        {
            return false;
        }

        var signer = catalog.SignerInfos[0];
        var digest = signer.SignedAttributes.Cast<CryptographicAttributeObject>()
            .SelectMany(attribute => attribute.Values.Cast<AsnEncodedData>())
            .OfType<Pkcs9MessageDigest>()
            .FirstOrDefault();
        return digest != null && digest.MessageDigest.AsSpan().SequenceEqual(AuthenticodeSigner.ComputeMessageDigest(
            HashAlgorithmName.FromOid(signer.DigestAlgorithm.Value!), catalog.ContentInfo.Content));
    }

    /// <inheritdoc />
    public async Task SignAsync(Stream file, AuthenticodeSigner signer, CancellationToken cancellationToken)
    {
        var trustList = Read(file).ContentInfo.Content;
        Write(file, await signer.SignAsync(new SignedContent(ObjectIdentifiers.CertificateTrustList, trustList), cancellationToken));
    }

    /// <inheritdoc />
    public void RemoveSignature(Stream file)
    {
        var catalog = Read(file);
        if (catalog.SignerInfos.Count != 0)
        {
            Write(file, EncodeUnsigned(catalog.ContentInfo.Content));
        }
    }

    private static SignedCms Read(Stream file)
    {
        var catalog = new SignedCms();
        try
        {
            catalog.Decode(file.ReadBytes(0, checked((int)file.Length)));
            if (catalog.ContentInfo.ContentType.Value == ObjectIdentifiers.CertificateTrustList &&
                new AsnReader(catalog.ContentInfo.Content, AsnEncodingRules.BER).ReadSequence().ReadSequence()
                    .ReadObjectIdentifier() == ObjectIdentifiers.CatalogList)
            {
                return catalog;
            }
        }
        catch (Exception e) when (e is CryptographicException or AsnContentException)
        {
            throw new InvalidDataException("The file is not a catalog", e);
        }

        throw new InvalidDataException("The file is not a catalog");
    }

    private static bool HasDataBehindCatalog(Stream file)
    {
        AsnDecoder.ReadEncodedValue(file.ReadBytes(0, checked((int)file.Length)), AsnEncodingRules.BER, out _, out _, out var length);
        return length != file.Length;
    }

    private static void Write(Stream file, byte[] catalog)
    {
        file.Position = 0;
        file.Write(catalog);
        file.SetLength(catalog.Length);
    }

    /// <summary>
    /// Encodes a catalog without hash algorithms, certificates and signers.
    /// </summary>
    private static byte[] EncodeUnsigned(byte[] trustList)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(ObjectIdentifiers.SignedData);
            using (writer.PushSequence(Context0))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                writer.PushSetOf().Dispose();
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(ObjectIdentifiers.CertificateTrustList);
                    using (writer.PushSequence(Context0))
                    {
                        writer.WriteEncodedValue(trustList);
                    }
                }

                writer.PushSetOf().Dispose();
            }
        }

        return writer.Encode();
    }
}
