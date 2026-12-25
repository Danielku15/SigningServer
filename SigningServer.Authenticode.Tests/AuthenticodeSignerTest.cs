using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.Signatures;
using SigningServer.Authenticode.Timestamps;

namespace SigningServer.Authenticode.Tests;

public class AuthenticodeSignerTest
{
    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0);

    private static readonly SignedContent Content = new(ObjectIdentifiers.SpcIndirectData, Convert.FromHexString("3006020101020102"));

    [TestCase("MD5")]
    [TestCase("SHA1")]
    [TestCase("SHA256")]
    [TestCase("SHA384")]
    [TestCase("SHA512")]
    public async Task RsaSignaturesAreValid(string algorithm)
    {
        TestCertificates.RequireSignaturesWith(new HashAlgorithmName(algorithm));

        var signedData = Decode(await CreateSigner(TestCertificates.Rsa, algorithm).SignAsync(Content, default));

        signedData.CheckSignature(verifySignatureOnly: true);
        signedData.ContentInfo.ContentType.Value.Should().Be(Content.ContentType);
        signedData.ContentInfo.Content.Should().Equal(Content.Encoded);
        signedData.SignerInfos[0].DigestAlgorithm.Value.Should().Be(CryptoConfig.MapNameToOID(algorithm));
        signedData.SignerInfos[0].SignatureAlgorithm.Value.Should().Be("1.2.840.113549.1.1.1");
    }

    [Test]
    public async Task EcdsaSignaturesAreDerEncodedAndNamedByTheKey()
    {
        foreach (var (certificate, algorithm) in new[] { (TestCertificates.EcP256, "SHA256"), (TestCertificates.EcP384, "SHA384") })
        {
            var signer = Decode(await CreateSigner(certificate, algorithm).SignAsync(Content, default)).SignerInfos[0];

            signer.SignatureAlgorithm.Value.Should().Be("1.2.840.10045.2.1");
            var signature = new AsnReader(signer.GetSignature(), AsnEncodingRules.DER).ReadSequence();
            signature.ReadInteger().Sign.Should().Be(1);
            signature.ReadInteger().Sign.Should().Be(1);
            signature.HasData.Should().BeFalse();
        }
    }

    [Test]
    public async Task OnlyContentTypeAndMessageDigestAreSigned()
    {
        var signer = Decode(await CreateSigner(TestCertificates.Rsa).SignAsync(Content, default)).SignerInfos[0];

        signer.SignedAttributes.Cast<CryptographicAttributeObject>().Select(a => a.Oid.Value)
            .Should().Equal("1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4");
        signer.UnsignedAttributes.Count.Should().Be(0);
    }

    [Test]
    public async Task MessageDigestExcludesTagAndLengthOfTheContent()
    {
        var signer = Decode(await CreateSigner(TestCertificates.Rsa).SignAsync(Content, default)).SignerInfos[0];

        var digest = signer.SignedAttributes.Cast<CryptographicAttributeObject>()
            .SelectMany(a => a.Values.Cast<AsnEncodedData>()).OfType<Pkcs9MessageDigest>().Single();
        digest.MessageDigest.Should().Equal(SHA256.HashData(Content.Encoded.AsSpan(2)));
    }

    [Test]
    public async Task CertificatesAreEmbeddedOnceAndSorted()
    {
        var signer = new AuthenticodeSigner(TestCertificates.Rsa, TestCertificates.GetPrivateKey(TestCertificates.Rsa), HashAlgorithmName.SHA256)
        {
            AdditionalCertificates = [TestCertificates.Root, TestCertificates.Rsa, TestCertificates.EcP256, TestCertificates.Root]
        };

        var embedded = ReadCertificates(await signer.SignAsync(Content, default));

        embedded.Should().BeEquivalentTo(new[] { TestCertificates.Root, TestCertificates.Rsa, TestCertificates.EcP256 }.Select(c => Convert.ToHexString(c.RawData)));
        embedded.Should().BeInAscendingOrder(StringComparer.Ordinal);
    }

    [Test]
    public async Task TimestampIsStoredAsUnsignedAttribute()
    {
        var server = new FixedTimestampServer(new Timestamp("1.2.3.4", Convert.FromHexString("04021234"), [TestCertificates.Timestamping]));
        var signer = new AuthenticodeSigner(TestCertificates.Rsa, TestCertificates.GetPrivateKey(TestCertificates.Rsa), HashAlgorithmName.SHA256)
        {
            TimestampServer = server
        };

        var signature = await signer.SignAsync(Content, default);

        var info = Decode(signature).SignerInfos[0];
        info.CheckSignature(verifySignatureOnly: true);
        server.Signature.Should().Equal(info.GetSignature());
        info.UnsignedAttributes.Count.Should().Be(1);
        info.UnsignedAttributes[0].Oid.Value.Should().Be("1.2.3.4");
        info.UnsignedAttributes[0].Values.Count.Should().Be(1);
        info.UnsignedAttributes[0].Values[0].RawData.Should().Equal(Convert.FromHexString("04021234"));
        ReadCertificates(signature).Should().Contain(Convert.ToHexString(TestCertificates.Timestamping.RawData));
    }

    [Test]
    public async Task PrivateKeyOfAnotherCertificateIsRejected()
    {
        var signers = new[]
        {
            new AuthenticodeSigner(TestCertificates.Rsa, TestCertificates.GetPrivateKey(TestCertificates.Root), HashAlgorithmName.SHA256),
            new AuthenticodeSigner(TestCertificates.Rsa, TestCertificates.GetPrivateKey(TestCertificates.EcP256), HashAlgorithmName.SHA256),
            new AuthenticodeSigner(TestCertificates.EcP256, TestCertificates.GetPrivateKey(TestCertificates.EcP384), HashAlgorithmName.SHA256)
        };

        foreach (var signer in signers)
        {
            var sign = () => signer.SignAsync(Content, default);
            await sign.Should().ThrowAsync<CryptographicException>().WithMessage("*does not belong*");
        }
    }

    [Test]
    public async Task ExpiredCertificateIsRejected()
    {
        var sign = () => CreateSigner(TestCertificates.Expired).SignAsync(Content, default);

        await sign.Should().ThrowAsync<CryptographicException>().WithMessage("*only valid from*");
    }

    private static AuthenticodeSigner CreateSigner(X509Certificate2 certificate, string algorithm = "SHA256") =>
        new(certificate, TestCertificates.GetPrivateKey(certificate), new HashAlgorithmName(algorithm));

    private static SignedCms Decode(byte[] signature)
    {
        var signedData = new SignedCms();
        signedData.Decode(signature);
        return signedData;
    }

    private static List<string> ReadCertificates(byte[] signature)
    {
        var contentInfo = new AsnReader(signature, AsnEncodingRules.DER).ReadSequence();
        contentInfo.ReadObjectIdentifier();
        var signedData = contentInfo.ReadSequence(Context0).ReadSequence();
        signedData.ReadInteger().Should().Be(1);
        signedData.ReadSetOf();
        signedData.ReadSequence();
        var certificates = signedData.ReadSetOf(Context0);
        var result = new List<string>();
        while (certificates.HasData)
        {
            result.Add(Convert.ToHexString(certificates.ReadEncodedValue().Span));
        }

        return result;
    }

    private sealed class FixedTimestampServer(Timestamp timestamp) : ITimestampServer
    {
        public byte[]? Signature { get; private set; }

        public Task<Timestamp> TimestampAsync(byte[] signature, HashAlgorithmName hashAlgorithm, System.Threading.CancellationToken cancellationToken)
        {
            Signature = signature;
            return Task.FromResult(timestamp);
        }
    }
}
