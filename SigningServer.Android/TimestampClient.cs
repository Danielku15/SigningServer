using System;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Threading;
using System.Threading.Tasks;

namespace SigningServer.Android;

/// <summary>
/// Requests timestamps from RFC 3161 servers.
/// </summary>
internal static class TimestampClient
{
    private const int MaxAttempts = 5;
    private static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(1);
    private static readonly HttpClient Client = new() { Timeout = TimeSpan.FromSeconds(30) };

    /// <summary>
    /// Requests a timestamp for the signature of the given signer.
    /// </summary>
    /// <exception cref="IOException">The server did not provide a valid timestamp.</exception>
    public static async Task<Rfc3161TimestampToken> RequestAsync(string url, SignerInfo signerInfo,
        HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken)
    {
        if (hashAlgorithm == HashAlgorithmName.SHA1)
        {
            hashAlgorithm = HashAlgorithmName.SHA256;
        }

        for (var attempt = 1;; attempt++)
        {
            try
            {
                var request = Rfc3161TimestampRequest.CreateFromSignerInfo(signerInfo, hashAlgorithm,
                    requestSignerCertificates: true, nonce: RandomNumberGenerator.GetBytes(8));
                using var content = new ByteArrayContent(request.Encode());
                content.Headers.ContentType = new MediaTypeHeaderValue("application/timestamp-query");
                using var response = await Client.PostAsync(url, content, cancellationToken);
                response.EnsureSuccessStatusCode();
                return request.ProcessResponse(await response.Content.ReadAsByteArrayAsync(cancellationToken), out _);
            }
            catch (Exception e) when (e is HttpRequestException or CryptographicException or TaskCanceledException &&
                                      !cancellationToken.IsCancellationRequested)
            {
                if (attempt == MaxAttempts)
                {
                    throw new IOException($"Could not get a timestamp from {url}: {e.Message}", e);
                }

                await Task.Delay(RetryDelay, cancellationToken);
            }
        }
    }
}
