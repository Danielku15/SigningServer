using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace SigningServer.Authenticode.Timestamps;

/// <summary>
/// The communication with timestamp servers, including the repetition of failed requests (Docs/authenticode/timestamp.md).
/// </summary>
public abstract class HttpTimestampServer(HttpClient client, Uri address) : ITimestampServer
{
    private const int MaxAttempts = 6;

    /// <summary>
    /// The pause after the first failed attempt. It gets longer with every attempt.
    /// </summary>
    internal TimeSpan RetryDelay { get; init; } = TimeSpan.FromMilliseconds(500);

    /// <inheritdoc />
    /// <exception cref="TimestampException">The server did not provide a valid timestamp.</exception>
    public async Task<Timestamp> TimestampAsync(byte[] signature, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken)
    {
        for (var attempt = 1;; attempt++)
        {
            try
            {
                return await RequestAsync(signature, hashAlgorithm, cancellationToken);
            }
            catch (Exception e) when (IsServerFailure(e) && !cancellationToken.IsCancellationRequested)
            {
                if (attempt == MaxAttempts || !IsTransient(e))
                {
                    throw new TimestampException($"Could not get a timestamp from {address}: {e.Message}", e);
                }
            }

            await Task.Delay(RetryDelay * attempt, cancellationToken);
        }
    }

    /// <summary>
    /// Performs a single attempt.
    /// </summary>
    private protected abstract Task<Timestamp> RequestAsync(byte[] signature, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken);

    private protected async Task<byte[]> PostAsync(string contentType, byte[] body, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, address);
        request.Headers.CacheControl = new CacheControlHeaderValue { NoCache = true };
        request.Content = new ByteArrayContent(body);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(contentType);
        using var response = await client.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsByteArrayAsync(cancellationToken);
    }

    private static bool IsServerFailure(Exception exception) =>
        exception is HttpRequestException or TimestampException or TaskCanceledException;

    private static bool IsTransient(Exception exception) => exception switch
    {
        TimestampException e => e.IsTransient,
        HttpRequestException { StatusCode: { } status } => status is HttpStatusCode.TooManyRequests or >= HttpStatusCode.InternalServerError,
        _ => true
    };
}
