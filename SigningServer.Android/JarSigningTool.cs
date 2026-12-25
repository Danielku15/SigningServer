using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Android.Jar;
using SigningServer.Android.Zip;
using SigningServer.Core;

namespace SigningServer.Android;

/// <summary>
/// Signs Java archives and Android App Bundles like the <c>jarsigner</c> tool of the JDK.
/// </summary>
/// <remarks>https://docs.oracle.com/en/java/javase/21/docs/specs/jar/jar.html#signed-jar-file</remarks>
public class JarSigningTool : ISigningTool
{
    private const ushort DefaultDate = 0x3a21; // 2009-01-01

    private static readonly HashSet<string> JarSupportedExtension =
        new(StringComparer.InvariantCultureIgnoreCase) { ".jar", ".aab" };

    private static readonly Dictionary<string, HashAlgorithmName> JarSupportedHashAlgorithms =
        new(StringComparer.InvariantCultureIgnoreCase)
        {
            ["SHA1"] = HashAlgorithmName.SHA1,
            ["SHA256"] = HashAlgorithmName.SHA256,
            ["SHA384"] = HashAlgorithmName.SHA384,
            ["SHA512"] = HashAlgorithmName.SHA512
        };

    public string FormatName => "Java Applications";

    /// <inheritdoc />
    public IReadOnlyList<string> SupportedFileExtensions => JarSupportedExtension.ToArray();

    /// <inheritdoc />
    public IReadOnlyList<string> SupportedHashAlgorithms => JarSupportedHashAlgorithms.Keys.ToArray();

    /// <inheritdoc />
    public bool IsFileSupported(string fileName) => JarSupportedExtension.Contains(Path.GetExtension(fileName));

    /// <inheritdoc />
    public async ValueTask<SignFileResponse> SignFileAsync(SignFileRequest signFileRequest,
        CancellationToken cancellationToken)
    {
        var successResult = SignFileResponseStatus.FileSigned;
        if (await IsFileSignedAsync(signFileRequest.InputFilePath, cancellationToken))
        {
            if (!signFileRequest.OverwriteSignature)
            {
                return SignFileResponse.FileAlreadySignedError;
            }

            successResult = SignFileResponseStatus.FileResigned;
        }

        var certificate = await signFileRequest.Certificate.Value;
        var privateKey = await signFileRequest.PrivateKey.Value;
        if (!JarSupportedHashAlgorithms.TryGetValue(signFileRequest.HashAlgorithm ?? "", out var hashAlgorithm))
        {
            hashAlgorithm = HashAlgorithmName.SHA256;
        }

        var outputFileName = signFileRequest.InputFilePath + ".signed";
        try
        {
            using var input = new ZipReader(signFileRequest.InputFilePath);
            var entries = input.Entries
                .Where(e => !JarSignature.IsSignatureRelated(e.Name))
                .OrderBy(e => e.LocalHeaderOffset)
                .ToList();
            var manifestEntry = input.Entries.FirstOrDefault(e =>
                e.Name.Equals(JarSignature.ManifestName, StringComparison.OrdinalIgnoreCase));
            var (manifest, signatureFile) = JarSignature.Create(
                manifestEntry == null ? null : input.ReadContent(manifestEntry),
                ComputeDigests(input, entries, hashAlgorithm, cancellationToken),
                new JarSignatureOptions { HashAlgorithm = hashAlgorithm, CreatedBy = AndroidApkSigningTool.CreatedBy });
            var signatureBlock = await JarSignatureBlock.CreateAsync(signatureFile, certificate,
                CertificateChain.GetIntermediates(certificate), privateKey, hashAlgorithm,
                signFileRequest.TimestampServer, cancellationToken);

            await using (var output = File.Create(outputFileName))
            {
                var newest = entries.OrderByDescending(e => (e.Date, e.Time)).FirstOrDefault();
                var (date, time) = newest == null ? (DefaultDate, (ushort)0) : (newest.Date, newest.Time);
                var signaturePath = JarSignature.MetaInf + JarSignature.GetSafeSignerName(GetSignerName(certificate));

                // Java only finds manifest and signature when streaming a JAR if they are the first entries.
                var writer = new ZipWriter(output);
                writer.CopyPrefix(input);
                writer.AddEntry(JarSignature.ManifestName, manifest, date, time);
                writer.AddEntry(signaturePath + ".SF", signatureFile, date, time);
                writer.AddEntry(signaturePath + JarSignatureBlock.GetExtension(certificate), signatureBlock, date, time);
                foreach (var entry in entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    writer.CopyEntry(input, entry);
                }

                writer.Finish(input.Comment);
            }

            return new SignFileResponse(successResult, string.Empty,
                [new SignFileResponseFileInfo(signFileRequest.OriginalFileName, outputFileName)]);
        }
        catch
        {
            File.Delete(outputFileName);
            throw;
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> IsFileSignedAsync(string inputFileName, CancellationToken cancellationToken)
    {
        using var input = new ZipReader(inputFileName);
        return ValueTask.FromResult(input.Entries.Any(e => JarSignature.IsSignatureFile(e.Name)) &&
                                    input.Entries.Any(e => JarSignature.IsSignatureBlock(e.Name)));
    }

    private static List<KeyValuePair<string, byte[]>> ComputeDigests(ZipReader input, List<ZipEntry> entries,
        HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken)
    {
        var digests = new List<KeyValuePair<string, byte[]>>(entries.Count);
        foreach (var entry in entries.Where(e => !e.IsDirectory))
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var content = input.OpenContent(entry);
            digests.Add(new(entry.Name, CryptographicOperations.HashData(hashAlgorithm, content)));
        }

        return digests;
    }

    private static string GetSignerName(X509Certificate2 certificate)
    {
        var friendlyName = OperatingSystem.IsWindows() ? certificate.FriendlyName : "";
        return string.IsNullOrEmpty(friendlyName)
            ? certificate.GetNameInfo(X509NameType.SimpleName, false)
            : friendlyName;
    }
}
