using System;
using System.IO;
using System.Security.Cryptography;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.Catalogs;
using SigningServer.Authenticode.Formats;

namespace SigningServer.Authenticode.Tests;

public class CatalogBuilderTest
{
    [Test]
    public void ImagesHaveOneEntryForEachDigest()
    {
        using var image = new MemoryStream(new TestImage().ToArray());
        var sha1 = Convert.ToHexString(PortableExecutableFormat.ComputeDigest(image, HashAlgorithmName.SHA1));
        var sha256 = Convert.ToHexString(PortableExecutableFormat.ComputeDigest(image, HashAlgorithmName.SHA256));
        var builder = new CatalogBuilder();
        builder.AddImage(image);
        builder.AddImage(image);

        var list = builder.Build(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));

        // The members are the ones of the worked examples in Docs/authenticode/catalog.md.
        var memberInfo = "3010060A2B0601040182370C0203" + "31028000";
        var member1 = "302A" + "0414" + sha1 + "3112" + memberInfo;
        var member256 = "308195" + "0420" + sha256 + "3171" + memberInfo + "305D060A2B060104018237020104" + "314F" + "304D" +
                        "3018060A2B06010401823702010F" + "300A030205A0A004A2028000" + "3031300D06096086480165030402010500" + "0420" + sha256;
        var isSha1First = string.CompareOrdinal(sha1, sha256) < 0;
        var members = isSha1First ? member1 + member256 : member256 + member1;
        var identifier = Convert.ToHexString(SHA256.HashData(Convert.FromHexString(isSha1First ? sha1 + sha256 : sha256 + sha1)).AsSpan(0, 16));
        list.ContentType.Should().Be("1.3.6.1.4.1.311.10.1");
        Convert.ToHexString(list.Encoded)[8..].Should().Be(
            "300C060A2B0601040182370C0101" + "0410" + identifier + "170D" + Convert.ToHexString("260102030405Z"u8) +
            "300E060A2B0601040182370C01030500" + "3081C4" + members);
    }

    [Test]
    public void AttributesAreExtensions()
    {
        var builder = new CatalogBuilder();
        builder.AddAttribute("OSAttr", "2:6.2");

        Convert.ToHexString(builder.Build(DateTimeOffset.UtcNow).Encoded).Should().EndWith(
            "A036" + "3034" + "3032060A2B0601040182370C0201" + "0424" + "3022" + "1E0C004F00530041007400740072" + "020410010001" + "040C32003A0036002E0032000000");
    }

    [Test]
    public void OtherFilesAreRejected()
    {
        var add = () => new CatalogBuilder().AddImage(new MemoryStream(new byte[1024]));

        add.Should().Throw<InvalidDataException>();
    }
}
