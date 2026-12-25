using System;
using System.Formats.Asn1;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// Cabinet files (Docs/authenticode/cabinet.md).
/// </summary>
public sealed class CabinetFormat : IAuthenticodeFormat
{
    private const int SignatureAlignment = 8;

    /// <summary>
    /// The class id of an <c>SpcSerializedObject</c> which contains attributes.
    /// </summary>
    private static readonly byte[] AttributesClassId =
        [0xA6, 0xB5, 0x86, 0xD5, 0xB4, 0xA1, 0x24, 0x66, 0xAE, 0x05, 0xA2, 0x17, 0xDA, 0x8E, 0x60, 0xD6];

    /// <inheritdoc />
    public bool IsSigned(Stream file)
    {
        var header = CabinetHeader.Read(file);
        if (header.SignatureSize == 0)
        {
            return false;
        }

        var content = SpcIndirectDataContent.FromSignature(file.ReadBytes(header.CabinetSize, checked((int)header.SignatureSize)));
        return content.Digest.Span.SequenceEqual(ComputeDigest(file, header, header, content.HashAlgorithm));
    }

    /// <inheritdoc />
    public async Task SignAsync(Stream file, AuthenticodeSigner signer, CancellationToken cancellationToken)
    {
        var header = CabinetHeader.Read(file);
        var signedHeader = header.WithSpaceForSignature();
        var content = new SpcIndirectDataContent(ObjectIdentifiers.SpcLink, EncodeEnhancedHash(signedHeader, signer.HashAlgorithm),
            signer.HashAlgorithm, ComputeDigest(file, header, signedHeader, signer.HashAlgorithm));
        var signature = await signer.SignAsync(content.ToSignedContent(), cancellationToken);
        var padding = Alignment.GetPadding(signature.Length, SignatureAlignment);

        file.MoveRange(header.Length, signedHeader.Length, header.CabinetSize - header.Length);
        signedHeader.Write(file, (uint)(signature.Length + padding));
        file.Position = signedHeader.CabinetSize;
        file.Write(signature);
        file.Write(new byte[padding]);
        file.SetLength(file.Position);
    }

    /// <inheritdoc />
    public void RemoveSignature(Stream file)
    {
        var header = CabinetHeader.Read(file);
        if (header.SignatureSize != 0)
        {
            header.Write(file, 0);
            file.SetLength(header.CabinetSize);
        }
    }

    /// <summary>
    /// Computes the digest of the cabinet as if its header was already replaced by <paramref name="newHeader"/>.
    /// </summary>
    private static byte[] ComputeDigest(Stream cabinet, CabinetHeader header, CabinetHeader newHeader, HashAlgorithmName hashAlgorithm)
    {
        using var hash = IncrementalHash.CreateHash(hashAlgorithm);
        newHeader.AppendTo(hash);
        hash.AppendRange(cabinet, header.Length, header.CabinetSize);
        return hash.GetHashAndReset();
    }

    /// <summary>
    /// Encodes an <c>SpcLink</c> with a digest of the length of the cabinet.
    /// </summary>
    private static byte[] EncodeEnhancedHash(CabinetHeader header, HashAlgorithmName hashAlgorithm)
    {
        var digest = CryptographicOperations.HashData(hashAlgorithm, header.CabinetSizeField);
        var attributes = new AsnWriter(AsnEncodingRules.DER);
        using (attributes.PushSetOf())
        {
            attributes.WriteAttribute(ObjectIdentifiers.EnhancedHash, w => w.WriteOctetString(digest));
        }

        var link = new AsnWriter(AsnEncodingRules.DER);
        using (link.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
        {
            link.WriteOctetString(AttributesClassId);
            link.WriteOctetString(attributes.Encode());
        }

        return link.Encode();
    }
}
