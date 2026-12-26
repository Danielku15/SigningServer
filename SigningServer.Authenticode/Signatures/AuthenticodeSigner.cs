using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Authenticode.Timestamps;

namespace SigningServer.Authenticode.Signatures;

/// <summary>
/// Creates the PKCS #7 signatures which are embedded into the files (Docs/authenticode/signature.md).
/// </summary>
/// <param name="certificate">The certificate of the signer.</param>
/// <param name="privateKey">The private key of the certificate.</param>
/// <param name="hashAlgorithm">The algorithm for all digests of the signature.</param>
public sealed class AuthenticodeSigner(
    X509Certificate2 certificate,
    AsymmetricAlgorithm privateKey,
    HashAlgorithmName hashAlgorithm)
{
    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0);
    private static readonly Asn1Tag Context1 = new(TagClass.ContextSpecific, 1);

    public X509Certificate2 Certificate => certificate;
    public HashAlgorithmName HashAlgorithm => hashAlgorithm;

    /// <summary>
    /// Further certificates to embed, usually the issuers of the certificate.
    /// </summary>
    public IReadOnlyCollection<X509Certificate2> AdditionalCertificates { get; init; } = [];

    /// <summary>
    /// The server which confirms the time of the signature, or null for signatures without timestamp.
    /// </summary>
    public ITimestampServer? TimestampServer { get; init; }

    /// <summary>
    /// Signs the content.
    /// </summary>
    /// <returns>The DER encoded signature including the content.</returns>
    /// <exception cref="CryptographicException">The certificate is expired or does not belong to the private key.</exception>
    public async Task<byte[]> SignAsync(SignedContent content, CancellationToken cancellationToken)
    {
        EnsureCertificateIsValid();

        var messageDigest = ComputeMessageDigest(hashAlgorithm, content.Encoded);

        // The attributes are signed as plain SET OF, but stored with the tag [0].
        var signedAttributes = new AsnWriter(AsnEncodingRules.DER);
        WriteSignedAttributes(signedAttributes, null, content.ContentType, messageDigest);
        var signature = SignHash(CryptographicOperations.HashData(hashAlgorithm, signedAttributes.Encode()));

        var timestamp = TimestampServer == null
            ? null
            : await TimestampServer.TimestampAsync(signature, hashAlgorithm, cancellationToken);

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(ObjectIdentifiers.SignedData);
            using (writer.PushSequence(Context0))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                using (writer.PushSetOf())
                {
                    writer.WriteAlgorithmIdentifier(hashAlgorithm);
                }

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(content.ContentType);
                    using (writer.PushSequence(Context0))
                    {
                        writer.WriteEncodedValue(content.Encoded);
                    }
                }

                WriteCertificates(writer, timestamp);
                using (writer.PushSetOf())
                using (writer.PushSequence())
                {
                    writer.WriteInteger(1);
                    using (writer.PushSequence())
                    {
                        writer.WriteEncodedValue(certificate.IssuerName.RawData);
                        writer.WriteInteger(certificate.SerialNumberBytes.Span);
                    }

                    writer.WriteAlgorithmIdentifier(hashAlgorithm);
                    WriteSignedAttributes(writer, Context0, content.ContentType, messageDigest);
                    writer.WriteAlgorithmIdentifier(privateKey is RSA
                        ? ObjectIdentifiers.RsaEncryption
                        : ObjectIdentifiers.EcPublicKey);
                    writer.WriteOctetString(signature);
                    if (timestamp != null)
                    {
                        using (writer.PushSetOf(Context1))
                        {
                            writer.WriteAttribute(timestamp.AttributeType, w => w.WriteEncodedValue(timestamp.AttributeValue));
                        }
                    }
                }
            }
        }

        return writer.Encode();
    }

    /// <summary>
    /// Computes the digest of a content without its tag and length. PKCS #7 excludes them, unlike its successor CMS.
    /// </summary>
    internal static byte[] ComputeMessageDigest(HashAlgorithmName hashAlgorithm, byte[] encodedContent)
    {
        AsnDecoder.ReadEncodedValue(encodedContent, AsnEncodingRules.BER, out var offset, out var length, out _);
        return CryptographicOperations.HashData(hashAlgorithm, encodedContent.AsSpan(offset, length));
    }

    private static void WriteSignedAttributes(AsnWriter writer, Asn1Tag? tag, string contentType, byte[] messageDigest)
    {
        using (writer.PushSetOf(tag))
        {
            writer.WriteAttribute(ObjectIdentifiers.ContentType, w => w.WriteObjectIdentifier(contentType));
            writer.WriteAttribute(ObjectIdentifiers.MessageDigest, w => w.WriteOctetString(messageDigest));
        }
    }

    private void WriteCertificates(AsnWriter writer, Timestamp? timestamp)
    {
        using (writer.PushSetOf(Context0))
        {
            var certificates = AdditionalCertificates.Prepend(certificate).Concat(timestamp?.Certificates ?? []);
            foreach (var embedded in certificates.DistinctBy(c => c.Thumbprint))
            {
                writer.WriteEncodedValue(embedded.RawData);
            }
        }
    }

    private byte[] SignHash(byte[] hash)
    {
        byte[] signature;
        bool isValid;
        switch (privateKey)
        {
            case RSA rsa:
                signature = rsa.SignHash(hash, hashAlgorithm, RSASignaturePadding.Pkcs1);
                using (var publicKey = certificate.GetRSAPublicKey())
                {
                    isValid = publicKey?.VerifyHash(hash, signature, hashAlgorithm, RSASignaturePadding.Pkcs1) == true;
                }

                break;
            case ECDsa ecdsa:
                signature = ecdsa.SignHash(hash, DSASignatureFormat.Rfc3279DerSequence);
                using (var publicKey = certificate.GetECDsaPublicKey())
                {
                    isValid = publicKey?.VerifyHash(hash, signature, DSASignatureFormat.Rfc3279DerSequence) == true;
                }

                break;
            default:
                throw new NotSupportedException($"Private keys of the type {privateKey.GetType().Name} are not supported");
        }

        return isValid
            ? signature
            : throw new CryptographicException($"The private key does not belong to the certificate '{certificate.Subject}'");
    }

    private void EnsureCertificateIsValid()
    {
        var now = DateTime.Now;
        if (now < certificate.NotBefore || now > certificate.NotAfter)
        {
            throw new CryptographicException(
                $"The certificate '{certificate.Subject}' is only valid from {certificate.NotBefore:u} to {certificate.NotAfter:u}");
        }
    }
}
