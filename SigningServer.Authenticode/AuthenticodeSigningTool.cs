using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using SigningServer.Authenticode.Formats;
using SigningServer.Authenticode.Signatures;
using SigningServer.Authenticode.Timestamps;
using SigningServer.Core;

namespace SigningServer.Authenticode;

/// <summary>
/// Signs Windows file formats with Authenticode signatures.
/// </summary>
public class AuthenticodeSigningTool(ILogger<AuthenticodeSigningTool> logger) : ISigningTool
{
    private const int SharingViolation = unchecked((int)0x80070020);
    private const int MaxOpenAttempts = 10;
    private static readonly TimeSpan OpenRetryDelay = TimeSpan.FromMilliseconds(50);

    private static readonly PortableExecutableFormat PortableExecutable = new();
    private static readonly PowerShellFormat PowerShell = new();
    private static readonly AppPackageFormat AppPackage = new();
    private static readonly EncryptedAppPackageFormat EncryptedAppPackage = new();

    private static readonly Dictionary<string, IAuthenticodeFormat> Formats =
        new(StringComparer.OrdinalIgnoreCase)
        {
            [".exe"] = PortableExecutable,
            [".dll"] = PortableExecutable,
            [".sys"] = PortableExecutable,
            [".arx"] = PortableExecutable,
            [".cat"] = new CatalogFormat(),
            [".cab"] = new CabinetFormat(),
            [".msi"] = new InstallerFormat(),
            [".ps1"] = PowerShell,
            [".psm1"] = PowerShell,
            [".appx"] = AppPackage,
            [".msix"] = AppPackage,
            [".appxbundle"] = AppPackage,
            [".msixbundle"] = AppPackage,
            [".eappx"] = EncryptedAppPackage,
            [".emsix"] = EncryptedAppPackage,
            [".eappxbundle"] = EncryptedAppPackage,
            [".emsixbundle"] = EncryptedAppPackage
        };

    private static readonly HashAlgorithmName[] HashAlgorithms =
    [
        HashAlgorithmName.SHA1, HashAlgorithmName.MD5, HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512
    ];

    /// <inheritdoc />
    public string FormatName => "Windows Authenticode";

    /// <inheritdoc />
    public IReadOnlyList<string> SupportedFileExtensions => Formats.Keys.ToArray();

    /// <inheritdoc />
    public IReadOnlyList<string> SupportedHashAlgorithms => HashAlgorithms.Select(a => a.Name!).ToArray();

    /// <inheritdoc />
    public bool IsFileSupported(string fileName) => Formats.ContainsKey(Path.GetExtension(fileName));

    /// <inheritdoc />
    /// <remarks>
    /// A file whose content was changed after signing is not considered signed.
    /// </remarks>
    public ValueTask<bool> IsFileSignedAsync(string inputFileName, CancellationToken cancellationToken)
    {
        using var file = File.OpenRead(inputFileName);
        try
        {
            return ValueTask.FromResult(GetFormat(inputFileName).IsSigned(file));
        }
        catch (Exception e) when (e is InvalidDataException or CryptographicException)
        {
            logger.LogDebug(e, "File {File} has no valid signature", inputFileName);
            return ValueTask.FromResult(false);
        }
    }

    /// <inheritdoc />
    public async ValueTask<SignFileResponse> SignFileAsync(SignFileRequest signFileRequest,
        CancellationToken cancellationToken)
    {
        var path = signFileRequest.InputFilePath;
        var isSigned = await IsFileSignedAsync(path, cancellationToken);
        if (isSigned && !signFileRequest.OverwriteSignature)
        {
            logger.LogTrace("File {File} is already signed, abort signing", path);
            return SignFileResponse.FileAlreadySignedError;
        }

        try
        {
            var signer = await CreateSignerAsync(signFileRequest);
            await using var file = await OpenForChangeAsync(path, cancellationToken);
            await GetFormat(path).SignAsync(file, signer, cancellationToken);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            logger.LogError(e, "Signing of {File} failed", path);
            return new SignFileResponse(SignFileResponseStatus.FileNotSignedError, e.Message, null);
        }

        logger.LogTrace("File {File} successfully signed", path);
        return new SignFileResponse(
            isSigned ? SignFileResponseStatus.FileResigned : SignFileResponseStatus.FileSigned,
            string.Empty,
            [new SignFileResponseFileInfo(signFileRequest.OriginalFileName, path)]);
    }

    /// <summary>
    /// Removes the signature of the file, if there is one.
    /// </summary>
    public void UnsignFile(string fileName)
    {
        using var file = new FileStream(fileName, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
        GetFormat(fileName).RemoveSignature(file);
    }

    private async Task<AuthenticodeSigner> CreateSignerAsync(SignFileRequest request)
    {
        var certificate = await request.Certificate.Value;
        var privateKey = await request.PrivateKey.Value;
        var hashAlgorithm = HashAlgorithms.FirstOrDefault(
            a => string.Equals(a.Name, request.HashAlgorithm, StringComparison.OrdinalIgnoreCase), HashAlgorithmName.SHA256);
        return new AuthenticodeSigner(certificate, privateKey, hashAlgorithm)
        {
            AdditionalCertificates = CertificateChain.GetIssuers(certificate, logger),
            TimestampServer = TimestampServer.Create(request.TimestampServer, hashAlgorithm)
        };
    }

    /// <summary>
    /// Opens a file and waits if it is in use. Virus scanners on Windows open files directly after they were written.
    /// </summary>
    private static async Task<FileStream> OpenForChangeAsync(string path, CancellationToken cancellationToken)
    {
        for (var attempt = 1;; attempt++)
        {
            try
            {
                return new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
            }
            catch (IOException e) when (e.HResult == SharingViolation && attempt < MaxOpenAttempts)
            {
                await Task.Delay(OpenRetryDelay * attempt, cancellationToken);
            }
        }
    }

    private static IAuthenticodeFormat GetFormat(string fileName) => Formats[Path.GetExtension(fileName)];
}
