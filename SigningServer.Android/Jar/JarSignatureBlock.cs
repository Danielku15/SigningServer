using System;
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
    private const string TimestampTokenOid = "1.2.840.113549.1.9.16.2.14";

    /// <summary>
    /// Gets the file extension of the signature block, which depends on the type of the key.
    /// </summary>
    public static string GetExtension(X509Certificate2 certificate) => certificate.PublicKey.Oid.Value switch
    {
        "1.2.840.113549.1.1.1" => ".RSA",
        "1.2.840.10045.2.1" => ".EC",
        "1.2.840.10040.4.1" => ".DSA",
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
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, certificate, privateKey)
        {
            DigestAlgorithm = Oid.FromOidValue(CryptoConfig.MapNameToOID(hashAlgorithm.Name!)!, OidGroup.HashAlgorithm),
            IncludeOption = X509IncludeOption.EndCertOnly
        };
        signer.Certificates.AddRange(intermediates);
        cms.ComputeSignature(signer);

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
}
