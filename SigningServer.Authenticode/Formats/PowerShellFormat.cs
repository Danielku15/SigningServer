using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// PowerShell scripts (Docs/authenticode/powershell.md). The signature is a block of comments at the end.
/// </summary>
public sealed partial class PowerShellFormat : IAuthenticodeFormat
{
    private const string NewLine = "\r\n";
    private const string Comment = "# ";
    private const string BeginMarker = Comment + "SIG # Begin signature block";
    private const string EndMarker = Comment + "SIG # End signature block";
    private const int Base64LineLength = 64;
    private const int MinLength = 4;
    private const int Version = 0x10000;

    private static readonly Guid FormatId = new("603BCC1F-4B59-4E08-B724-D2C6297EF351");

    /// <param name="Text">The signed text: everything in front of the signature block and the line break before it.</param>
    /// <param name="Signature">The signature, or null if there is none or if Windows does not recognize it because of its line breaks.</param>
    /// <param name="Encoding">The encoding of the file.</param>
    private sealed record Script(string Text, byte[]? Signature, Encoding Encoding)
    {
        public int TextLength => Encoding.GetByteCount(Text);
    }

    /// <summary>
    /// Matches a signature block up to the end of the text. The line breaks can be different from the ones which were written.
    /// </summary>
    [GeneratedRegex(@"\G" + BeginMarker + @"\r?\n(?:# (?<base64>[A-Za-z0-9+/=]*)\r?\n)+" + EndMarker + @"\s*\z", RegexOptions.CultureInvariant)]
    private static partial Regex SignatureBlock { get; }

    /// <inheritdoc />
    public bool IsSigned(Stream file)
    {
        var script = Read(file);
        if (script.Signature == null)
        {
            return false;
        }

        var content = SpcIndirectDataContent.FromSignature(script.Signature);
        return content.Digest.Span.SequenceEqual(ComputeDigest(script.Text, content.HashAlgorithm));
    }

    /// <inheritdoc />
    public async Task SignAsync(Stream file, AuthenticodeSigner signer, CancellationToken cancellationToken)
    {
        var script = Read(file);
        var content = new SpcIndirectDataContent(ObjectIdentifiers.SpcSipInfo, SpcSipInfo.Encode(Version, FormatId),
            signer.HashAlgorithm, ComputeDigest(script.Text, signer.HashAlgorithm));
        var signature = await signer.SignAsync(content.ToSignedContent(), cancellationToken);

        file.Position = script.TextLength;
        file.Write(script.Encoding.GetBytes(EncodeSignatureBlock(signature)));
        file.SetLength(file.Position);
    }

    /// <inheritdoc />
    public void RemoveSignature(Stream file)
    {
        file.SetLength(Read(file).TextLength);
    }

    private static Script Read(Stream file)
    {
        if (file.Length < MinLength)
        {
            throw new InvalidDataException("The script is too short to be signed");
        }

        var bytes = file.ReadBytes(0, checked((int)file.Length));
        var encoding = PowerShellEncoding.Detect(bytes);
        string text;
        try
        {
            // UTF-16 does not have to be valid.
            text = encoding is UnicodeEncoding ? new string(MemoryMarshal.Cast<byte, char>(bytes)) : encoding.GetString(bytes);
        }
        catch (DecoderFallbackException e)
        {
            throw new InvalidDataException($"The script contains invalid characters for the encoding {encoding.WebName}", e);
        }

        var marker = text.IndexOf('\n' + BeginMarker, StringComparison.Ordinal) + 1;
        return marker == 0 ? new Script(text, null, encoding) : ReadSigned(text, marker, encoding);
    }

    private static Script ReadSigned(string text, int marker, Encoding encoding)
    {
        var match = SignatureBlock.Match(text, marker);
        if (!match.Success)
        {
            throw new InvalidDataException("The signature block of the script is damaged or not at the end");
        }

        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(string.Concat(match.Groups["base64"].Captures.Select(line => line.Value)));
        }
        catch (FormatException e)
        {
            throw new InvalidDataException("The signature block of the script is damaged", e);
        }

        var hasNewLine = text.AsSpan(0, marker).EndsWith(NewLine);
        var isUnchanged = hasNewLine && !match.Value.Replace(NewLine, "").Contains('\n') && match.Value.EndsWith(EndMarker + NewLine, StringComparison.Ordinal);
        return new Script(text[..(marker - (hasNewLine ? NewLine.Length : 1))], isUnchanged ? signature : null, encoding);
    }

    /// <summary>
    /// Computes the digest of the UTF-16 text, whatever the encoding of the file is.
    /// </summary>
    private static byte[] ComputeDigest(string text, HashAlgorithmName hashAlgorithm) =>
        CryptographicOperations.HashData(hashAlgorithm, MemoryMarshal.AsBytes(text.AsSpan()));

    private static string EncodeSignatureBlock(byte[] signature)
    {
        var base64 = Convert.ToBase64String(signature);
        var block = new StringBuilder(NewLine).Append(BeginMarker).Append(NewLine);
        for (var i = 0; i < base64.Length; i += Base64LineLength)
        {
            block.Append(Comment).Append(base64, i, Math.Min(Base64LineLength, base64.Length - i)).Append(NewLine);
        }

        return block.Append(EndMarker).Append(NewLine).ToString();
    }
}
