using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SigningServer.ClickOnce;

/// <summary>
/// Identifies public keys in the ways which ClickOnce manifests use.
/// </summary>
internal static class StrongName
{
    private const uint RsaSignatureAlgorithm = 0x00002400;
    private const uint Sha1Algorithm = 0x00008004;
    private const int TokenLength = 8;

    /// <summary>
    /// Gets the public key token: the last bytes of the SHA-1 digest of the key in reversed order.
    /// </summary>
    public static string GetPublicKeyToken(RSAParameters publicKey) =>
        Convert.ToHexStringLower(SHA1.HashData(EncodePublicKey(publicKey)).Reverse().Take(TokenLength).ToArray());

    /// <summary>
    /// Gets the SHA-1 digest of the public key of a certificate, which identifies the issuer of other certificates.
    /// </summary>
    public static string GetKeyHash(X509Certificate2 certificate) =>
        Convert.ToHexStringLower(SHA1.HashData(certificate.PublicKey.EncodedKeyValue.RawData));

    private static byte[] EncodePublicKey(RSAParameters publicKey)
    {
        using var key = new MemoryStream();
        using var writer = new BinaryWriter(key);
        writer.Write([0x06, 0x02, 0x00, 0x00]); // type and version
        writer.Write(RsaSignatureAlgorithm);
        writer.Write("RSA1"u8);
        writer.Write(publicKey.Modulus!.Length * 8);
        writer.Write(publicKey.Exponent!.Reverse().ToArray());
        writer.Write(new byte[sizeof(uint) - publicKey.Exponent!.Length]);
        writer.Write(publicKey.Modulus!.Reverse().ToArray());

        using var strongNameKey = new MemoryStream();
        using var keyWriter = new BinaryWriter(strongNameKey);
        keyWriter.Write(RsaSignatureAlgorithm);
        keyWriter.Write(Sha1Algorithm);
        keyWriter.Write((int)key.Length);
        keyWriter.Write(key.ToArray());
        return strongNameKey.ToArray();
    }
}
