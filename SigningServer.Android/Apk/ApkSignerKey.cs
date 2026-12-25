using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SigningServer.Android.Apk;

/// <summary>
/// A certificate with its private key.
/// </summary>
internal sealed record ApkSignerKey(X509Certificate2 Certificate, AsymmetricAlgorithm PrivateKey)
{
    public ApkSignatureAlgorithm Algorithm { get; } = ApkSignatureAlgorithm.ForCertificate(Certificate);

    public byte[] EncodedPublicKey => Certificate.PublicKey.ExportSubjectPublicKeyInfo();

    /// <exception cref="CryptographicException">The private key does not belong to the certificate.</exception>
    public byte[] Sign(byte[] data)
    {
        var signature = HashSigner.Sign(PrivateKey, data, Algorithm.HashAlgorithm);
        return Algorithm.Verify(Certificate, data, signature)
            ? signature
            : throw new CryptographicException("The private key does not belong to the certificate");
    }
}
