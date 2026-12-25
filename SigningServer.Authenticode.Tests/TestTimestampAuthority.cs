using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace SigningServer.Authenticode.Tests;

/// <summary>
/// Answers timestamp requests of both protocols without a network.
/// </summary>
internal sealed class TestTimestampAuthority : HttpMessageHandler
{
    public static readonly Uri Address = new("http://timestamp.test/");

    public X509Certificate2 Certificate { get; init; } = TestCertificates.Timestamping;

    /// <summary>Answers for the first requests. Later requests are answered correctly.</summary>
    public Queue<Func<HttpResponseMessage>> PreparedAnswers { get; } = new();

    /// <summary>Replaces the request before it is answered.</summary>
    public Func<byte[], byte[]> ModifyRequest { get; init; } = request => request;

    public List<(HttpRequestMessage Message, byte[] Body)> Requests { get; } = [];

    public HttpClient CreateClient() => new(this, disposeHandler: false);

    public static HttpResponseMessage Ok(byte[] body) => new(HttpStatusCode.OK) { Content = new ByteArrayContent(body) };

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var body = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
        Requests.Add((request, body));
        if (PreparedAnswers.TryDequeue(out var answer))
        {
            return answer();
        }

        body = ModifyRequest(body);
        return Ok(request.Content.Headers.ContentType!.MediaType == "application/timestamp-query"
            ? AnswerRfc3161(body)
            : AnswerAuthenticode(body));
    }

    private byte[] AnswerRfc3161(byte[] body)
    {
        Rfc3161TimestampRequest.TryDecode(body, out var request, out _);
        var info = new Rfc3161TimestampTokenInfo(new Oid("1.3.6.1.4.1.99999.1"), request!.HashAlgorithmId,
            request.GetMessageHash(), new byte[] { 1 }, DateTimeOffset.UtcNow, nonce: request.GetNonce());

        var signingCertificate = new AsnWriter(AsnEncodingRules.DER);
        using (signingCertificate.PushSequence())
        using (signingCertificate.PushSequence())
        using (signingCertificate.PushSequence())
        {
            signingCertificate.WriteOctetString(SHA256.HashData(Certificate.RawData));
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
        var request = new AsnReader(Convert.FromBase64String(Encoding.ASCII.GetString(body)), AsnEncodingRules.DER).ReadSequence();
        request.ReadObjectIdentifier();
        var content = request.ReadSequence();
        content.ReadObjectIdentifier();
        var signature = content.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadOctetString();
        var answer = Sign(new ContentInfo(signature), new Pkcs9SigningTime(DateTime.UtcNow));
        return Encoding.ASCII.GetBytes(Convert.ToBase64String(answer, Base64FormattingOptions.InsertLineBreaks) + "\n\0");
    }

    private byte[] Sign(ContentInfo content, AsnEncodedData attribute)
    {
        var signedData = new SignedCms(content);
        var signer = new CmsSigner(Certificate) { IncludeOption = X509IncludeOption.EndCertOnly };
        signer.SignedAttributes.Add(attribute);
        signedData.ComputeSignature(signer);
        return signedData.Encode();
    }
}
