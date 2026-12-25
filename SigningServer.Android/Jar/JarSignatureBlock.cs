using System;
using System.Formats.Asn1;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

namespace SigningServer.Android.Jar;

/// <summary>
/// Creates the signature block (<c>META-INF/*.RSA</c>, <c>*.EC</c>, <c>*.DSA</c>) for a signature file.
/// </summary>
internal static class JarSignatureBlock
{
    private const string OidDsa = "1.2.840.10040.4.1";
    private const string TimestampTokenOid = "1.2.840.113549.1.9.16.2.14";

    /// <summary>
    /// Gets the file extension of the signature block, which depends on the type of the key.
    /// </summary>
    public static string GetExtension(X509Certificate2 certificate) => certificate.PublicKey.Oid.Value switch
    {
        "1.2.840.113549.1.1.1" => ".RSA",
        "1.2.840.10045.2.1" => ".EC",
        OidDsa => ".DSA",
        _ => throw new NotSupportedException(
            $"Certificates with key type {certificate.PublicKey.Oid.FriendlyName ?? certificate.PublicKey.Oid.Value} are not supported")
    };

    /// <summary>
    /// Signs the signature file.
    /// </summary>
    /// <param name="signatureFile">The content to sign.</param>
    /// <param name="certificate">The certificate of the signer.</param>
    /// <param name="intermediates">Additional certificates to embed.</param>
    /// <param name="privateKey">The key belonging to the certificate. Only signing of hashes is required.</param>
    /// <param name="hashAlgorithm">The hash algorithm of the signature.</param>
    /// <param name="timestampServer">The URL of the RFC 3161 server, or an empty value to not add a timestamp.</param>
    /// <param name="cancellationToken">A token to support cancellation.</param>
    /// <returns>The DER encoded CMS message without the signed content.</returns>
    public static async Task<byte[]> CreateAsync(byte[] signatureFile, X509Certificate2 certificate,
        X509Certificate2Collection intermediates, AsymmetricAlgorithm privateKey, HashAlgorithmName hashAlgorithm,
        string? timestampServer, CancellationToken cancellationToken)
    {
        var cms = new SignedCms(new ContentInfo(signatureFile), true);
        cms.Decode(Encode(certificate, intermediates, hashAlgorithm, HashSigner.Sign(privateKey, signatureFile, hashAlgorithm)));

        // Guards against a private key which does not belong to the certificate.
        cms.CheckSignature(true);

        if (!string.IsNullOrWhiteSpace(timestampServer))
        {
            var signerInfo = cms.SignerInfos.Cast<SignerInfo>().Single();
            var token = await TimestampClient.RequestAsync(timestampServer, signerInfo, hashAlgorithm, cancellationToken);
            signerInfo.AddUnsignedAttribute(new AsnEncodedData(new Oid(TimestampTokenOid), token.AsSignedCms().Encode()));
        }

        return cms.Encode();
    }

    /// <summary>
    /// Encodes the CMS message (RFC 5652). <see cref="SignedCms"/> can't be used for this, as it identifies ECDSA
    /// signatures in a way which is not understood by Android before API level 21.
    /// </summary>
    private static byte[] Encode(X509Certificate2 certificate, X509Certificate2Collection intermediates,
        HashAlgorithmName hashAlgorithm, byte[] signature)
    {
        var digestOid = CryptoConfig.MapNameToOID(hashAlgorithm.Name!)!;
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.2.840.113549.1.7.2");
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                using (writer.PushSetOf())
                {
                    WriteAlgorithm(writer, digestOid);
                }

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier("1.2.840.113549.1.7.1");
                }

                using (writer.PushSetOf(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    writer.WriteEncodedValue(certificate.RawData);
                    foreach (var intermediate in intermediates)
                    {
                        writer.WriteEncodedValue(intermediate.RawData);
                    }
                }

                using (writer.PushSetOf())
                using (writer.PushSequence())
                {
                    writer.WriteInteger(1);
                    using (writer.PushSequence())
                    {
                        writer.WriteEncodedValue(certificate.IssuerName.RawData);
                        writer.WriteInteger(certificate.SerialNumberBytes.Span);
                    }

                    WriteAlgorithm(writer, digestOid);
                    WriteAlgorithm(writer, GetSignatureOid(certificate, hashAlgorithm));
                    writer.WriteOctetString(signature);
                }
            }
        }

        return writer.Encode();
    }

    private static string GetSignatureOid(X509Certificate2 certificate, HashAlgorithmName hashAlgorithm)
    {
        var keyOid = certificate.PublicKey.Oid.Value!;
        if (keyOid != OidDsa || hashAlgorithm == HashAlgorithmName.SHA1)
        {
            return keyOid;
        }

        // Android supports the identifier of the key only for SHA-1.
        return hashAlgorithm.Name switch
        {
            nameof(HashAlgorithmName.SHA256) => "2.16.840.1.101.3.4.3.2",
            nameof(HashAlgorithmName.SHA384) => "2.16.840.1.101.3.4.3.3",
            _ => "2.16.840.1.101.3.4.3.4"
        };
    }

    private static void WriteAlgorithm(AsnWriter writer, string oid)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(oid);
            writer.WriteNull();
        }
    }
}
