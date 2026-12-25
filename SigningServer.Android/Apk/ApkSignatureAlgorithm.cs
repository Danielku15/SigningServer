using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SigningServer.Android.Apk;

/// <summary>
/// A signature algorithm of the APK Signature Schemes v2 and newer.
/// </summary>
/// <remarks>https://source.android.com/docs/security/features/apksigning/v2#signature-algorithm-ids</remarks>
internal sealed record ApkSignatureAlgorithm(int Id, HashAlgorithmName HashAlgorithm, bool IsPss = false)
{
    private static readonly ApkSignatureAlgorithm RsaSha256 = new(0x0103, HashAlgorithmName.SHA256);
    private static readonly ApkSignatureAlgorithm RsaSha512 = new(0x0104, HashAlgorithmName.SHA512);
    private static readonly ApkSignatureAlgorithm EcdsaSha256 = new(0x0201, HashAlgorithmName.SHA256);
    private static readonly ApkSignatureAlgorithm EcdsaSha512 = new(0x0202, HashAlgorithmName.SHA512);
    private static readonly ApkSignatureAlgorithm DsaSha256 = new(0x0301, HashAlgorithmName.SHA256);

    private static readonly ApkSignatureAlgorithm[] All =
    [
        new(0x0101, HashAlgorithmName.SHA256, true), new(0x0102, HashAlgorithmName.SHA512, true),
        RsaSha256, RsaSha512, EcdsaSha256, EcdsaSha512, DsaSha256,
        new(0x0421, HashAlgorithmName.SHA256), new(0x0423, HashAlgorithmName.SHA256), new(0x0425, HashAlgorithmName.SHA256)
    ];

    public static ApkSignatureAlgorithm FromId(int id) =>
        All.FirstOrDefault(a => a.Id == id) ??
        throw new InvalidDataException($"Unsupported signature algorithm 0x{id:x4}");

    /// <summary>
    /// Gets the algorithm which <c>apksigner</c> uses for the key of the certificate.
    /// </summary>
    public static ApkSignatureAlgorithm ForCertificate(X509Certificate2 certificate)
    {
        using var rsa = certificate.GetRSAPublicKey();
        if (rsa != null)
        {
            return rsa.KeySize <= 3072 ? RsaSha256 : RsaSha512;
        }

        using var ecdsa = certificate.GetECDsaPublicKey();
        if (ecdsa != null)
        {
            return ecdsa.KeySize <= 256 ? EcdsaSha256 : EcdsaSha512;
        }

        return certificate.PublicKey.Oid.Value == "1.2.840.10040.4.1"
            ? DsaSha256
            : throw new NotSupportedException(
                $"Certificates with key type {certificate.PublicKey.Oid.FriendlyName ?? certificate.PublicKey.Oid.Value} are not supported");
    }

    public bool Verify(X509Certificate2 certificate, byte[] data, byte[] signature)
    {
        using var rsa = certificate.GetRSAPublicKey();
        if (rsa != null)
        {
            return rsa.VerifyData(data, signature, HashAlgorithm, IsPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1);
        }

        using var ecdsa = certificate.GetECDsaPublicKey();
        if (ecdsa != null)
        {
            return ecdsa.VerifyData(data, signature, HashAlgorithm, DSASignatureFormat.Rfc3279DerSequence);
        }

        using var dsa = certificate.GetDSAPublicKey();
        return dsa != null && dsa.VerifyData(data, signature, HashAlgorithm, DSASignatureFormat.Rfc3279DerSequence);
    }
}
