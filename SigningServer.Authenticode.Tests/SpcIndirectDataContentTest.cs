using System;
using System.Security.Cryptography;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Tests;

public class SpcIndirectDataContentTest
{
    /// <summary>The worked example of Docs/authenticode/signature.md.</summary>
    private const string Example =
        "304C3017060A2B06010401823702010F3009030100A004A20280003031300D0609608648016503040201050004206DD12879E85863DBAF42ECB641D626039A80662FB9D70F295A282692D85562F6";

    [Test]
    public void EncodesTheWorkedExample()
    {
        var content = new SpcIndirectDataContent(ObjectIdentifiers.SpcPeImageData,
            Convert.FromHexString("3009030100A004A2028000"), HashAlgorithmName.SHA256,
            Convert.FromHexString("6DD12879E85863DBAF42ECB641D626039A80662FB9D70F295A282692D85562F6")).ToSignedContent();

        content.ContentType.Should().Be("1.3.6.1.4.1.311.2.1.4");
        Convert.ToHexString(content.Encoded).Should().Be(Example);
    }

    [Test]
    public void ReadsTheContentOfASignature()
    {
        var written = new SpcIndirectDataContent("1.2.3", Convert.FromHexString("0500"), HashAlgorithmName.SHA384, new byte[48]);
        var signer = new AuthenticodeSigner(TestCertificates.Rsa, TestCertificates.GetPrivateKey(TestCertificates.Rsa), HashAlgorithmName.SHA384);
        var signature = signer.SignAsync(written.ToSignedContent(), default).Result;

        var read = SpcIndirectDataContent.FromSignature([.. signature, 0, 0, 0]);

        read.DataType.Should().Be("1.2.3");
        read.HashAlgorithm.Should().Be(HashAlgorithmName.SHA384);
        read.Data.ToArray().Should().Equal(written.Data.ToArray());
        read.Digest.ToArray().Should().Equal(written.Digest.ToArray());
    }

    [Test]
    public void RejectsOtherContent()
    {
        var signer = new AuthenticodeSigner(TestCertificates.Rsa, TestCertificates.GetPrivateKey(TestCertificates.Rsa), HashAlgorithmName.SHA256);
        var signature = signer.SignAsync(new SignedContent("1.2.3", Convert.FromHexString("3000")), default).Result;

        var read = () => SpcIndirectDataContent.FromSignature(signature);

        read.Should().Throw<CryptographicException>();
    }
}
