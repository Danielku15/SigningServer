using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using SigningServer.Authenticode.Signatures;
using SigningServer.Authenticode.Timestamps;
using SigningServer.Core;

namespace SigningServer.ClickOnce;

/// <summary>
/// Signs deployment and application manifests of ClickOnce.
/// </summary>
public class ClickOnceSigningTool(ILogger<ClickOnceSigningTool> logger) : ISigningTool
{
    private static readonly HashSet<string> SupportedExtensions = new(StringComparer.OrdinalIgnoreCase) { ".application", ".manifest" };

    /// <inheritdoc />
    public string FormatName => "Microsoft ClickOnce";

    /// <inheritdoc />
    public IReadOnlyList<string> SupportedFileExtensions => SupportedExtensions.ToArray();

    /// <inheritdoc />
    public IReadOnlyList<string> SupportedHashAlgorithms => ["SHA256"];

    /// <inheritdoc />
    public bool IsFileSupported(string fileName) => SupportedExtensions.Contains(Path.GetExtension(fileName));

    /// <inheritdoc />
    public ValueTask<bool> IsFileSignedAsync(string inputFileName, CancellationToken cancellationToken)
    {
        try
        {
            var manifest = ManifestFile.Load(inputFileName);
            return ValueTask.FromResult(manifest.DocumentElement!["Signature", SignedXml.XmlDsigNamespaceUrl] != null);
        }
        catch (InvalidDataException e)
        {
            logger.LogError(e, "Could not load ClickOnce manifest {File}", inputFileName);
            return ValueTask.FromResult(false);
        }
    }

    /// <inheritdoc />
    public async ValueTask<SignFileResponse> SignFileAsync(SignFileRequest signFileRequest, CancellationToken cancellationToken)
    {
        var path = signFileRequest.InputFilePath;
        var isSigned = await IsFileSignedAsync(path, cancellationToken);
        if (isSigned && !signFileRequest.OverwriteSignature)
        {
            return SignFileResponse.FileAlreadySignedError;
        }

        try
        {
            var certificate = await signFileRequest.Certificate.Value;
            if (await signFileRequest.PrivateKey.Value is not RSA privateKey)
            {
                throw new NotSupportedException("ClickOnce manifests can only be signed with RSA certificates");
            }

            var manifest = ManifestFile.Load(path);
            var signer = new ManifestSigner(certificate, privateKey, CertificateChain.GetIssuers(certificate, logger))
            {
                TimestampServer = TimestampServer.Create(signFileRequest.TimestampServer, HashAlgorithmName.SHA256)
            };
            await signer.SignAsync(manifest, cancellationToken);
            manifest.Save(path);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            logger.LogError(e, "Signing of {File} failed", path);
            return new SignFileResponse(SignFileResponseStatus.FileNotSignedError, e.Message, null);
        }

        return new SignFileResponse(
            isSigned ? SignFileResponseStatus.FileResigned : SignFileResponseStatus.FileSigned,
            string.Empty,
            [new SignFileResponseFileInfo(signFileRequest.OriginalFileName, path)]);
    }

    /// <summary>
    /// Removes the signature of the file, if there is one.
    /// </summary>
    public void UnsignFile(string inputFileName)
    {
        var manifest = ManifestFile.Load(inputFileName);
        ManifestSigner.RemoveSignature(manifest);
        manifest.Save(inputFileName);
    }
}
