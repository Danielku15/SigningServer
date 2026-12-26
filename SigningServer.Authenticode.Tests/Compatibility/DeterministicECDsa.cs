using System;
using System.Linq;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// An ECDSA key without random numbers (RFC 6979). Equal digests have equal signatures.
/// </summary>
internal sealed class DeterministicECDsa : ECDsa
{
    private readonly ECPrivateKeyParameters _privateKey;
    private readonly ECDsa _key = Create();

    public DeterministicECDsa(string pem)
    {
        _key.ImportFromPem(pem);
        _privateKey = (ECPrivateKeyParameters)PrivateKeyFactory.CreateKey(_key.ExportPkcs8PrivateKey());
        LegalKeySizesValue = _key.LegalKeySizes;
        KeySizeValue = _key.KeySize;
    }

    public override byte[] SignHash(byte[] hash)
    {
        var signer = new ECDsaSigner(new HMacDsaKCalculator(new Sha256Digest()));
        signer.Init(true, _privateKey);
        var size = (KeySize + 7) / 8;
        return signer.GenerateSignature(hash).SelectMany(value =>
        {
            var bytes = value.ToByteArrayUnsigned();
            return new byte[size - bytes.Length].Concat(bytes);
        }).ToArray();
    }

    public override bool VerifyHash(byte[] hash, byte[] signature) => _key.VerifyHash(hash, signature);
}
