using System;
using System.Formats.Asn1;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace SigningServer.Android.Tests;

/// <summary>
/// A minimal local RFC 3161 timestamping authority.
/// </summary>
internal sealed class TestTimestampServer : IDisposable
{
    private readonly HttpListener _listener = new();
    private readonly X509Certificate2 _certificate;

    public string Url { get; }
    public int RequestCount { get; private set; }

    /// <summary>The number of upcoming requests which are answered with an HTTP error.</summary>
    public int FailingRequests { get; set; }

    public TestTimestampServer(X509Certificate2 certificate)
    {
        _certificate = certificate;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            Url = $"http://localhost:{((IPEndPoint)probe.LocalEndpoint).Port}/";
        }

        _listener.Prefixes.Add(Url);
        _listener.Start();
        _ = RunAsync();
    }

    private async Task RunAsync()
    {
        while (_listener.IsListening)
        {
            HttpListenerContext context;
            try
            {
                context = await _listener.GetContextAsync();
            }
            catch (Exception e) when (e is HttpListenerException or ObjectDisposedException)
            {
                return;
            }

            RequestCount++;
            if (FailingRequests > 0)
            {
                FailingRequests--;
                context.Response.StatusCode = 503;
                context.Response.Close();
                continue;
            }

            using var body = new MemoryStream();
            await context.Request.InputStream.CopyToAsync(body);
            context.Response.ContentType = "application/timestamp-reply";
            context.Response.Close(CreateResponse(body.ToArray()), false);
        }
    }

    private byte[] CreateResponse(byte[] encodedRequest)
    {
        if (!Rfc3161TimestampRequest.TryDecode(encodedRequest, out var request, out _))
        {
            throw new InvalidDataException("Invalid timestamp request");
        }

        var info = new Rfc3161TimestampTokenInfo(new Oid("1.3.6.1.4.1.99999.1"), request.HashAlgorithmId,
            request.GetMessageHash(), RandomNumberGenerator.GetBytes(8), DateTimeOffset.UtcNow, nonce: request.GetNonce());
        var cms = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), info.Encode()));
        var signer = new CmsSigner(_certificate) { IncludeOption = X509IncludeOption.ExcludeRoot };
        signer.SignedAttributes.Add(new AsnEncodedData(new Oid("1.2.840.113549.1.9.16.2.47"), SigningCertificateV2()));
        cms.ComputeSignature(signer);

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(0);
            }

            writer.WriteEncodedValue(cms.Encode());
        }

        return writer.Encode();
    }

    private byte[] SigningCertificateV2()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence())
        using (writer.PushSequence())
        {
            writer.WriteOctetString(SHA256.HashData(_certificate.RawData));
        }

        return writer.Encode();
    }

    public void Dispose() => _listener.Close();
}
