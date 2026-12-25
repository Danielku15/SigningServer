using System;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

namespace SigningServer.Authenticode.Signatures;

/// <summary>
/// Binds the digest of a file to the format of the file (Docs/authenticode/signature.md, SpcIndirectDataContent).
/// </summary>
/// <param name="DataType">The object identifier of the file format.</param>
/// <param name="Data">The DER encoding of the format specific data.</param>
/// <param name="HashAlgorithm">The algorithm of the digest.</param>
/// <param name="Digest">The digest of the file, as defined by its format.</param>
internal sealed record SpcIndirectDataContent(
    string DataType,
    ReadOnlyMemory<byte> Data,
    HashAlgorithmName HashAlgorithm,
    ReadOnlyMemory<byte> Digest)
{
    public SignedContent ToSignedContent()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(DataType);
                writer.WriteEncodedValue(Data.Span);
            }

            using (writer.PushSequence())
            {
                writer.WriteAlgorithmIdentifier(HashAlgorithm);
                writer.WriteOctetString(Digest.Span);
            }
        }

        return new SignedContent(ObjectIdentifiers.SpcIndirectData, writer.Encode());
    }

    /// <summary>
    /// Reads the content of a signature.
    /// </summary>
    /// <param name="signature">The PKCS #7 signature. Data after it is ignored.</param>
    /// <exception cref="CryptographicException">The signature is damaged or has another content.</exception>
    public static SpcIndirectDataContent FromSignature(ReadOnlySpan<byte> signature)
    {
        var signedData = new SignedCms();
        signedData.Decode(signature);
        if (signedData.ContentInfo.ContentType.Value != ObjectIdentifiers.SpcIndirectData)
        {
            throw new CryptographicException("The signature does not contain the digest of a file");
        }

        try
        {
            var content = new AsnReader(signedData.ContentInfo.Content, AsnEncodingRules.BER).ReadSequence();
            var data = content.ReadSequence();
            var digest = content.ReadSequence();
            return new SpcIndirectDataContent(
                data.ReadObjectIdentifier(),
                data.ReadEncodedValue(),
                HashAlgorithmName.FromOid(digest.ReadSequence().ReadObjectIdentifier()),
                digest.ReadOctetString());
        }
        catch (AsnContentException e)
        {
            throw new CryptographicException("The content of the signature is damaged", e);
        }
    }
}
