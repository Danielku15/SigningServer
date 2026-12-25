using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.Formats;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Tests;

public class PowerShellFormatTest
{
    private const string Text = "Write-Output 'x'\r\nExit 0";
    private const string TextWithUmlaut = "# \u00FC\r\nExit 0";
    private const string TextWithLateUmlaut = "Write-Output 'more than 32 characters' # \u00FC";

    private static readonly byte[] Utf8Mark = [0xEF, 0xBB, 0xBF];
    private static readonly byte[] Utf16Mark = [0xFF, 0xFE];

    private static readonly FormatTester Format = new(new PowerShellFormat());

    #region Signature Block

    [Test]
    public async Task BlockIsAppendedToTheUnchangedScript([Values("", "\n", "\r\n")] string end)
    {
        var script = Encoding.ASCII.GetBytes(Text + end);

        var signed = await Format.SignAsync(script);

        signed[..script.Length].Should().Equal(script);
        var block = Encoding.ASCII.GetString(signed[script.Length..]);
        block.Should().StartWith("\r\n# SIG # Begin signature block\r\n# MII").And.EndWith("\r\n# SIG # End signature block\r\n");
        block.Replace("\r\n", "").Should().NotContain("\n");
        var lines = block.Split("\r\n")[2..^2];
        lines[..^1].Should().OnlyContain(line => line.Length == 2 + 64);
        lines[^1].Length.Should().BeInRange(3, 2 + 64);
        Format.IsSigned(signed).Should().BeTrue();
    }

    [Test]
    public async Task BlockHasTheEncodingOfTheScript()
    {
        byte[] script = [.. Utf16Mark, .. Encoding.Unicode.GetBytes(TextWithUmlaut)];

        var signed = await Format.SignAsync(script);

        Encoding.Unicode.GetString(signed[script.Length..]).Should().StartWith("\r\n# SIG # Begin signature block\r\n");
        Format.IsSigned(signed).Should().BeTrue();
    }

    [Test]
    public async Task ExistingSignatureIsReplaced()
    {
        var script = Encoding.ASCII.GetBytes(Text);

        var resigned = await Format.SignAsync(await Format.SignAsync(script, FormatTester.Ecdsa));

        resigned.Should().Equal(await Format.SignAsync(script));
    }

    [Test]
    public async Task RemovingTheSignatureRestoresTheScript([Values("", "\n", "\r\n\r\n")] string end)
    {
        byte[] script = [.. Utf8Mark, .. Encoding.UTF8.GetBytes(TextWithUmlaut + end)];

        Format.RemoveSignature(await Format.SignAsync(script)).Should().Equal(script);
        Format.RemoveSignature(script).Should().Equal(script);
    }

    [Test]
    public async Task ChangedLineBreaksMakeTheSignatureInvalidButReplaceable()
    {
        var script = Encoding.ASCII.GetBytes(Text);
        var signed = await Format.SignAsync(script);
        var block = Encoding.ASCII.GetString(signed[script.Length..]);

        foreach (var changed in new[] { block + "\r\n", block[..^2], block.Replace("\r\n", "\n"), block[1..] })
        {
            byte[] file = [.. script, .. Encoding.ASCII.GetBytes(changed)];
            Format.IsSigned(file).Should().BeFalse();
            (await Format.SignAsync(file)).Should().Equal(signed);
        }
    }

    [Test]
    public async Task DamagedBlocksAreRejected()
    {
        const string damaged = "*damaged*";
        var signed = Encoding.ASCII.GetString(await Format.SignAsync(Encoding.ASCII.GetBytes(Text)));

        ShouldBeRejected(signed + "Exit 1", damaged);
        ShouldBeRejected(signed[..^10], damaged);
        ShouldBeRejected(signed.Replace("# SIG # End", "Exit 1\r\n# SIG # End"), damaged);
        ShouldBeRejected(signed.Replace("# MII", "# MI"), damaged);
        ShouldBeRejected(signed + signed[Text.Length..], damaged);
        ShouldBeRejected("$x = '\r\n# SIG # Begin signature block\r\n'", damaged);
    }

    [Test]
    public async Task FileIsUnchangedIfSigningFails()
    {
        await Format.ShouldBeUnchangedIfSigningFails(Encoding.ASCII.GetBytes(Text));
    }

    #endregion

    #region Digest

    /// <summary>The test vector of Docs/authenticode/powershell.md.</summary>
    [Test]
    public async Task DigestOfTheTestVector()
    {
        var content = ReadContent(await Format.SignAsync("\"Hello\"\r\n\r\n"u8.ToArray()), Encoding.ASCII);

        Convert.ToHexStringLower(content.Digest.Span).Should().Be("2b0efe0b670cb54e5d30969a77baffdf32e96a16753116c32db35058eaf496fd");
        content.DataType.Should().Be("1.3.6.1.4.1.311.2.1.30");
        Convert.ToHexString(content.Data.Span).Should().Be("302602030100000410" + "1FCC3B60594B084EB724D2C6297EF351" + "020100020100020100020100020100");
    }

    [Test]
    public async Task DigestCoversTheUtf16TextIncludingTheByteOrderMark()
    {
        byte[] expected = [.. Utf16Mark, .. Encoding.Unicode.GetBytes(TextWithUmlaut)];

        await DigestShouldBe([.. Utf8Mark, .. Encoding.UTF8.GetBytes(TextWithUmlaut)], Encoding.UTF8, expected);
        await DigestShouldBe(expected, Encoding.Unicode, expected);
    }

    [Test]
    public async Task ScriptsWithoutMarkAreUtf8IfTheFirst32BytesContainACompleteCharacter()
    {
        await DigestShouldBe(Encoding.UTF8.GetBytes(TextWithUmlaut), Encoding.UTF8, Encoding.Unicode.GetBytes(TextWithUmlaut));

        var atTheEnd = new string('#', 30) + "\u00FC";
        await DigestShouldBe(Encoding.UTF8.GetBytes(atTheEnd), Encoding.UTF8, Encoding.Unicode.GetBytes(atTheEnd));
    }

    [Test]
    public async Task OtherScriptsWithoutMarkUseTheCodePage()
    {
        // The bytes of the UTF-8 character are two characters in the code page.
        await DigestShouldBe(Encoding.UTF8.GetBytes(TextWithLateUmlaut), Encoding.Latin1,
            Encoding.Unicode.GetBytes(TextWithLateUmlaut.Replace("\u00FC", "\u00C3\u00BC")));
        await DigestShouldBe(Encoding.Latin1.GetBytes(TextWithUmlaut), Encoding.Latin1, Encoding.Unicode.GetBytes(TextWithUmlaut));

        // The limit of 32 bytes is within the character.
        var cutOff = new string('#', 31) + "\u00FC";
        await DigestShouldBe(Encoding.UTF8.GetBytes(cutOff), Encoding.Latin1, Encoding.Unicode.GetBytes(cutOff.Replace("\u00FC", "\u00C3\u00BC")));
    }

    [Test]
    public async Task Utf16DoesNotHaveToBeValid()
    {
        byte[] script = [.. Utf16Mark, .. Encoding.Unicode.GetBytes(Text), 0x00, 0xD8, 0x23, 0x00];

        await DigestShouldBe(script, Encoding.Unicode, script);
    }

    [Test]
    public async Task ChangedScriptIsNotSigned()
    {
        var signed = await Format.SignAsync(Encoding.ASCII.GetBytes(Text));

        signed[0] ^= 1;

        Format.IsSigned(signed).Should().BeFalse();
    }

    #endregion

    #region Rejected Files

    [Test]
    public void UnsupportedEncodingsAreRejected()
    {
        Format.ShouldBeRejected([0xFE, 0xFF, .. Encoding.BigEndianUnicode.GetBytes(Text)], "*big endian*");
        Format.ShouldBeRejected(Encoding.Unicode.GetBytes(Text), "*unknown*");
        Format.ShouldBeRejected([.. Utf16Mark, .. Encoding.Unicode.GetBytes(Text), 0x23], "*incomplete*");
    }

    [Test]
    public void InvalidUtf8IsRejected()
    {
        const string invalid = "*invalid characters*utf-8*";
        Format.ShouldBeRejected([.. Utf8Mark, .. "# "u8, 0xFC, 0x0A], invalid);
        Format.ShouldBeRejected([.. Encoding.UTF8.GetBytes(TextWithUmlaut + new string('#', 32)), 0xFC, 0x0A], invalid);
        Format.ShouldBeRejected([.. "# "u8, 0xC0, 0xAF, 0x0A], invalid); // overlong
        Format.ShouldBeRejected([.. "# "u8, 0xED, 0xA0, 0x80, 0x0A], invalid); // surrogate
        Format.ShouldBeRejected([.. "# "u8, 0xF8, 0x88, 0x80, 0x80, 0x80, 0x0A], invalid); // five bytes
    }

    [Test]
    public void ShortFilesAreRejected()
    {
        Format.ShouldBeRejected([], "*too short*");
        Format.ShouldBeRejected("#aa"u8.ToArray(), "*too short*");
    }

    #endregion

    private static void ShouldBeRejected(string script, string message) => Format.ShouldBeRejected(Encoding.ASCII.GetBytes(script), message);

    private static async Task DigestShouldBe(byte[] script, Encoding encoding, byte[] digestedBytes) =>
        ReadContent(await Format.SignAsync(script), encoding).Digest.ToArray().Should().Equal(SHA256.HashData(digestedBytes));

    private static SpcIndirectDataContent ReadContent(byte[] signed, Encoding encoding)
    {
        var lines = encoding.GetString(signed).Split("\r\n");
        var base64 = lines.SkipWhile(line => line != "# SIG # Begin signature block").Skip(1).TakeWhile(line => line != "# SIG # End signature block");
        return SpcIndirectDataContent.FromSignature(Convert.FromBase64String(string.Concat(base64.Select(line => line[2..]))));
    }
}
