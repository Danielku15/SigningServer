using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Testing;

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

        return Ok(new TimestampAuthority(Certificate).Answer(request.Content.Headers.ContentType!.MediaType, ModifyRequest(body)));
    }
}
