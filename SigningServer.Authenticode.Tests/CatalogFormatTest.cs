using System;
using System.Formats.Asn1;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.Formats;

namespace SigningServer.Authenticode.Tests;

public class CatalogFormatTest
{
    private const string SignedData = "1.2.840.113549.1.7.2";
    private const string CertificateTrustList = "1.3.6.1.4.1.311.10.1";
    private const string CatalogList = "1.3.6.1.4.1.311.12.1.1";

    private static readonly FormatTester Format = new(new CatalogFormat());

    [Test]
    public async Task ContentIsSignedUnchanged()
    {
        var catalog = Decode(await Format.SignAsync(CreateCatalog()));

        catalog.CheckSignature(verifySignatureOnly: true);
        catalog.ContentInfo.ContentType.Value.Should().Be(CertificateTrustList);
        catalog.ContentInfo.Content.Should().Equal(CreateTrustList(CatalogList));
        catalog.SignerInfos[0].SignedAttributes.Cast<CryptographicAttributeObject>()
            .SelectMany(a => a.Values.Cast<Pkcs9AttributeObject>()).OfType<Pkcs9ContentType>().Single()
            .ContentType.Value.Should().Be(CertificateTrustList);
    }

    [Test]
    public async Task ExistingSignatureIsReplaced()
    {
        var resigned = await Format.SignAsync(await Format.SignAsync(CreateCatalog(), FormatTester.Ecdsa));

        resigned.Should().Equal(await Format.SignAsync(CreateCatalog()));
    }

    [Test]
    public async Task RemovingTheSignatureRestoresTheUnsignedCatalog()
    {
        Format.RemoveSignature(await Format.SignAsync(CreateCatalog())).Should().Equal(CreateCatalog());
        Format.RemoveSignature(CreateCatalog()).Should().Equal(CreateCatalog());
    }

    [Test]
    public async Task OnlyCatalogsWithSignerAreSigned()
    {
        Format.IsSigned(CreateCatalog()).Should().BeFalse();
        Format.IsSigned(await Format.SignAsync(CreateCatalog())).Should().BeTrue();
    }

    [Test]
    public async Task ChangedCatalogIsNotSigned()
    {
        var signed = await Format.SignAsync(CreateCatalog());

        signed[signed.AsSpan().IndexOf("list-identifier!"u8)] ^= 1;

        Format.IsSigned(signed).Should().BeFalse();
    }

    [Test]
    public async Task FileIsUnchangedIfSigningFails()
    {
        await Format.ShouldBeUnchangedIfSigningFails(CreateCatalog());
    }

    [Test]
    public void OtherFilesAreRejected()
    {
        Format.ShouldBeRejected([], "*not a catalog*");
        Format.ShouldBeRejected(new byte[100], "*not a catalog*");
        Format.ShouldBeRejected(CreateCatalog(contentType: "1.2.3"), "*not a catalog*");
        Format.ShouldBeRejected(CreateCatalog(usage: "1.2.3"), "*not a catalog*");
    }

    private static SignedCms Decode(byte[] catalog)
    {
        var signedData = new SignedCms();
        signedData.Decode(catalog);
        return signedData;
    }

    private static byte[] CreateCatalog(string contentType = CertificateTrustList, string usage = CatalogList)
    {
        var context0 = new Asn1Tag(TagClass.ContextSpecific, 0);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(SignedData);
            using (writer.PushSequence(context0))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                writer.PushSetOf().Dispose();
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(contentType);
                    using (writer.PushSequence(context0))
                    {
                        writer.WriteEncodedValue(CreateTrustList(usage));
                    }
                }

                writer.PushSetOf().Dispose();
            }
        }

        return writer.Encode();
    }

    private static byte[] CreateTrustList(string usage)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(usage);
            }

            writer.WriteOctetString("list-identifier!"u8);
            writer.WriteUtcTime(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        }

        return writer.Encode();
    }
}
