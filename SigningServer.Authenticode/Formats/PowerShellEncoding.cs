using System;
using System.IO;
using System.Numerics;
using System.Text;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// Selects the encoding of a script in the same way as Windows, because the signature covers the decoded text.
/// </summary>
internal static class PowerShellEncoding
{
    /// <summary>
    /// The number of bytes at the start which decide the encoding of scripts without byte order mark.
    /// </summary>
    private const int ProbeLength = 32;

    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly UnicodeEncoding Utf16 = new(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: false);

    static PowerShellEncoding() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    /// <exception cref="InvalidDataException">Windows does not support the encoding, or it is ambiguous.</exception>
    public static Encoding Detect(ReadOnlySpan<byte> script)
    {
        if (script.StartsWith(Encoding.UTF8.Preamble))
        {
            return Utf8;
        }

        if (script.StartsWith(Encoding.Unicode.Preamble))
        {
            return script.Length % 2 == 0 ? Utf16 : throw new InvalidDataException("The UTF-16 text of the script is incomplete");
        }

        if (script.StartsWith(Encoding.BigEndianUnicode.Preamble))
        {
            throw new InvalidDataException("Scripts in UTF-16 with big endian byte order cannot be signed");
        }

        var start = script[..Math.Min(script.Length, ProbeLength)];
        if (start.Contains((byte)0))
        {
            throw new InvalidDataException("The encoding of the script is unknown. Save it as UTF-8 with byte order mark");
        }

        return HasUtf8Pattern(start) ? Utf8 : GetSystemCodePage();
    }

    /// <summary>
    /// Checks for at least one complete sequence of several bytes, and for no incomplete one. Whether the sequences are
    /// valid does not matter here: Windows selects UTF-8 for them as well and fails afterwards.
    /// </summary>
    private static bool HasUtf8Pattern(ReadOnlySpan<byte> text)
    {
        var found = false;
        for (var i = 0; i < text.Length; i++)
        {
            var length = BitOperations.LeadingZeroCount((uint)(byte)~text[i]) - 24;
            if (length == 0)
            {
                continue;
            }

            if (length == 1 || i + length > text.Length)
            {
                return false;
            }

            for (var end = i + length - 1; i < end; i++)
            {
                if ((text[i + 1] & 0xC0) != 0x80)
                {
                    return false;
                }
            }

            found = true;
        }

        return found;
    }

    /// <summary>
    /// Gets the code page for programs without Unicode. Only Windows has this setting, other systems use the one of Western Europe.
    /// </summary>
    private static Encoding GetSystemCodePage() =>
        Encoding.GetEncoding(OperatingSystem.IsWindows() ? 0 : 1252, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
}
