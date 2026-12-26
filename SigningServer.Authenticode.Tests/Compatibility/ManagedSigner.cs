using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading.Tasks;
using SigningServer.Authenticode.Formats;
using SigningServer.Authenticode.Timestamps;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// Signs the test cases with SigningServer.
/// </summary>
internal static class ManagedSigner
{
    private static readonly HttpClient Client = new();

    private static readonly Dictionary<string, IAuthenticodeFormat> Formats = new()
    {
        ["exe"] = new PortableExecutableFormat(), ["cat"] = new CatalogFormat(), ["cab"] = new CabinetFormat(), ["msi"] = new InstallerFormat(),
        ["ps1"] = new PowerShellFormat(), ["msix"] = new AppPackageFormat(), ["emsix"] = new EncryptedAppPackageFormat()
    };

    public static IAuthenticodeFormat GetFormat(string extension) => Formats[extension switch
    {
        "dll" or "sys" or "arx" => "exe",
        "psm1" => "ps1",
        "appx" or "appxbundle" or "msixbundle" => "msix",
        "eappx" or "eappxbundle" or "emsixbundle" => "emsix",
        _ => extension
    }];

    /// <summary>
    /// Signs a copy of the file.
    /// </summary>
    /// <returns>The signed file, or null if it is refused.</returns>
    public static byte[]? Sign(SigningCase signingCase, string? timestampServer) => Task.Run(async () =>
    {
        using var file = new MemoryStream();
        file.Write(signingCase.Create());
        try
        {
            await GetFormat(signingCase.Extension).SignAsync(file, signingCase.Certificate.CreateSigner(signingCase.HashAlgorithm, CreateTimestampServer(signingCase, timestampServer)), default);
            return file.ToArray();
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }).GetAwaiter().GetResult();

    public static bool IsSigned(string extension, byte[] content)
    {
        try
        {
            return GetFormat(extension).IsSigned(new MemoryStream(content));
        }
        catch (Exception e) when (e is InvalidDataException or CryptographicException)
        {
            return false;
        }
    }

    private static ITimestampServer? CreateTimestampServer(SigningCase signingCase, string? address)
    {
        if (!signingCase.HasTimestamp)
        {
            return null;
        }

        return signingCase.HashAlgorithm == HashAlgorithmName.SHA1
            ? new AuthenticodeTimestampServer(Client, new Uri(address!))
            : new Rfc3161TimestampServer(Client, new Uri(address!)) { UseNonce = false };
    }
}
