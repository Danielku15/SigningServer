using System;
using System.Net.Http;
using System.Security.Cryptography;

namespace SigningServer.Authenticode.Timestamps;

public static class TimestampServer
{
    private static readonly HttpClient Client = new() { Timeout = TimeSpan.FromSeconds(30) };

    /// <summary>
    /// Creates the client for a server, or null if there is no address. The older protocol is used for SHA-1 signatures,
    /// because systems which need them might not know RFC 3161.
    /// </summary>
    public static ITimestampServer? Create(string? address, HashAlgorithmName hashAlgorithm)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            return null;
        }

        return hashAlgorithm == HashAlgorithmName.SHA1
            ? new AuthenticodeTimestampServer(Client, new Uri(address))
            : new Rfc3161TimestampServer(Client, new Uri(address));
    }
}
