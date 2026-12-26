using System;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;

namespace SigningServer.Testing;

/// <summary>
/// Creates timestamps for RFC 3161 and for the older Authenticode protocol.
/// </summary>
/// <param name="certificate">The certificate with an RSA key which signs the timestamps.</param>
/// <param name="time">The time in all timestamps, or null for the current time. With a fixed time, equal requests have equal answers.</param>
public sealed class TimestampAuthority(X509Certificate2 certificate, DateTimeOffset? time = null)
{
    private const string Rfc3161ContentType = "application/timestamp-query";

    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0);

    private readonly Lock _signing = new();

    public byte[] Answer(string? contentType, byte[] request) => IsRfc3161(contentType) ? AnswerRfc3161(request) : AnswerAuthenticode(request);

    public static string GetAnswerContentType(string? contentType) => IsRfc3161(contentType) ? "application/timestamp-reply" : "application/octet-stream";

    private static bool IsRfc3161(string? contentType) => contentType?.StartsWith(Rfc3161ContentType, StringComparison.Ordinal) == true;

    /// <summary>
    /// Gets the signature value for which a request of the older protocol wants a timestamp.
    /// </summary>
    public static byte[] ReadAuthenticodeRequest(byte[] body)
    {
        var encoded = Convert.FromBase64String(Encoding.ASCII.GetString(body).TrimEnd('\0'));
        var request = new AsnReader(encoded, AsnEncodingRules.BER).ReadSequence();
        request.ReadObjectIdentifier();
        var content = request.ReadSequence();
        content.ReadObjectIdentifier();
        return content.ReadSequence(Context0).ReadOctetString();
    }

    private byte[] AnswerRfc3161(byte[] body)
    {
        if (!Rfc3161TimestampRequest.TryDecode(body, out var request, out _))
        {
            throw new CryptographicException("The timestamp request is damaged");
        }

        var info = new Rfc3161TimestampTokenInfo(new Oid("1.3.6.1.4.1.99999.1"), request.HashAlgorithmId,
            request.GetMessageHash(), new byte[] { 1 }, time ?? DateTimeOffset.UtcNow, nonce: request.GetNonce());

        var signingCertificate = new AsnWriter(AsnEncodingRules.DER);
        using (signingCertificate.PushSequence())
        using (signingCertificate.PushSequence())
        using (signingCertificate.PushSequence())
        {
            signingCertificate.WriteOctetString(SHA256.HashData(certificate.RawData));
        }

        var token = Sign(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), info.Encode()),
            new AsnEncodedData("1.2.840.113549.1.9.16.2.47", signingCertificate.Encode()));
        var response = new AsnWriter(AsnEncodingRules.DER);
        using (response.PushSequence())
        {
            using (response.PushSequence())
            {
                response.WriteInteger(0);
            }

            response.WriteEncodedValue(token);
        }

        return response.Encode();
    }

    private byte[] AnswerAuthenticode(byte[] body)
    {
        var answer = Sign(new ContentInfo(ReadAuthenticodeRequest(body)), new Pkcs9SigningTime((time ?? DateTimeOffset.UtcNow).UtcDateTime));
        return Encoding.ASCII.GetBytes(Convert.ToBase64String(answer, Base64FormattingOptions.InsertLineBreaks) + "\n\0");
    }

    private byte[] Sign(ContentInfo content, AsnEncodedData attribute)
    {
        var signedData = new SignedCms(content);
        var signer = new CmsSigner(certificate) { IncludeOption = X509IncludeOption.EndCertOnly };
        signer.SignedAttributes.Add(attribute);
        lock (_signing)
        {
            signedData.ComputeSignature(signer);
        }

        return signedData.Encode();
    }
}
