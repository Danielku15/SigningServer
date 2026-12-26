using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Threading.Tasks;

namespace SigningServer.Testing;

/// <summary>
/// A timestamp server on this computer, which can be used by managed code and by Windows. It records all requests.
/// </summary>
public sealed class LocalTimestampServer : IDisposable
{
    private const int FirstPort = 20000;
    private const int LastPort = 45000;
    private const int MaxAttempts = 50;

    private readonly TimestampAuthority _authority;
    private readonly HttpListener _listener;

    public LocalTimestampServer(TimestampAuthority authority)
    {
        _authority = authority;
        (_listener, Address) = Listen();
        _ = Task.Run(AcceptAsync);
    }

    public string Address { get; }

    public ConcurrentQueue<(string? ContentType, byte[] Body)> Requests { get; } = new();

    public void Dispose() => _listener.Close();

    /// <summary>
    /// Starts the server on a random port, because test projects run at the same time.
    /// </summary>
    private static (HttpListener Listener, string Address) Listen()
    {
        for (var attempt = 1;; attempt++)
        {
            var address = $"http://localhost:{Random.Shared.Next(FirstPort, LastPort)}/";
            var listener = new HttpListener { Prefixes = { address } };
            try
            {
                listener.Start();
                return (listener, address);
            }
            catch (HttpListenerException) when (attempt < MaxAttempts)
            {
                listener.Close();
            }
        }
    }

    private async Task AcceptAsync()
    {
        while (true)
        {
            HttpListenerContext context;
            try
            {
                context = await _listener.GetContextAsync();
            }
            catch (Exception e) when (e is HttpListenerException or ObjectDisposedException or InvalidOperationException)
            {
                return; // disposed
            }

            _ = Task.Run(() => AnswerAsync(context));
        }
    }

    private async Task AnswerAsync(HttpListenerContext context)
    {
        using var response = context.Response;
        try
        {
            using var body = new MemoryStream();
            await context.Request.InputStream.CopyToAsync(body);
            Requests.Enqueue((context.Request.ContentType, body.ToArray()));
            var answer = _authority.Answer(context.Request.ContentType, body.ToArray());
            response.ContentType = TimestampAuthority.GetAnswerContentType(context.Request.ContentType); // needed by Windows
            response.ContentLength64 = answer.Length;
            await response.OutputStream.WriteAsync(answer);
        }
        catch (Exception)
        {
            response.StatusCode = (int)HttpStatusCode.InternalServerError;
        }
    }
}
