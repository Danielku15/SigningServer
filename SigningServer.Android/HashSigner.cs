using System;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace SigningServer.Android;

/// <summary>
/// Signs data with keys which might only be able to sign hashes, like the ones in HSMs or on other machines.
/// </summary>
internal static class HashSigner
{
    /// <summary>
    /// Signs the data. RSA signatures use the PKCS #1 v1.5 padding, ECDSA and DSA signatures are DER encoded.
    /// </summary>
    public static byte[] Sign(AsymmetricAlgorithm privateKey, byte[] data, HashAlgorithmName hashAlgorithm)
    {
        var hash = CryptographicOperations.HashData(hashAlgorithm, data);
        return privateKey switch
        {
            RSA rsa => rsa.SignHash(hash, hashAlgorithm, RSASignaturePadding.Pkcs1),
            // The overloads creating DER encoded signatures rely on properties which are not provided by all keys.
            ECDsa ecdsa => EncodeDer(ecdsa.SignHash(hash)),
            DSA dsa => EncodeDer(dsa.CreateSignature(hash)),
            _ => throw new NotSupportedException($"Private keys of type {privateKey.GetType().Name} are not supported")
        };
    }

    private static byte[] EncodeDer(ReadOnlySpan<byte> signature)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteIntegerUnsigned(TrimZeros(signature[..(signature.Length / 2)]));
            writer.WriteIntegerUnsigned(TrimZeros(signature[(signature.Length / 2)..]));
        }

        return writer.Encode();
    }

    private static ReadOnlySpan<byte> TrimZeros(ReadOnlySpan<byte> value)
    {
        var start = value.IndexOfAnyExcept((byte)0);
        return start < 0 ? value[^1..] : value[start..];
    }
}
