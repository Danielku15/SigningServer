using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Android.Apk;
using SigningServer.Android.Jar;
using SigningServer.Android.Zip;
using SigningServer.Core;

namespace SigningServer.Android;

/// <summary>
/// Signs Android apps with the APK Signature Schemes v1, v2, v3, v3.1 and v4 like the <c>apksigner</c> tool.
/// </summary>
/// <remarks>https://source.android.com/docs/security/features/apksigning</remarks>
public class AndroidApkSigningTool : ISigningTool
{
    // These entries describe the previous signature or file layout.
    private static readonly HashSet<string> ObsoleteEntries = ["stamp-cert-sha256", "pinlist.meta"];

    // Leaves enough space for the signing block when checking the size limit before it is created.
    private const int MaxSigningBlockSize = 64 * 1024 * 1024;

    private static readonly HashSet<string> ApkSupportedExtension =
        new(StringComparer.InvariantCultureIgnoreCase) { ".apk" };

    private static readonly string[] ApkSupportedHashAlgorithms = ["Automatic"];

    public string FormatName => "Android Application Packages";

    /// <inheritdoc />
    public IReadOnlyList<string> SupportedFileExtensions => ApkSupportedExtension.ToArray();

    /// <inheritdoc />
    public IReadOnlyList<string> SupportedHashAlgorithms => ApkSupportedHashAlgorithms.ToArray();

    /// <inheritdoc />
    public bool IsFileSupported(string fileName) => ApkSupportedExtension.Contains(Path.GetExtension(fileName));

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

        var outputFileName = signFileRequest.InputFilePath + ".signed";
        var outputSignatureFileName = signFileRequest.InputFilePath + ".idsig";
        try
        {
            using (var input = new ZipReader(signFileRequest.InputFilePath))
            {
                var manifestEntry = input.Entries.FirstOrDefault(e => e.Name == AndroidManifest.EntryName) ??
                                    throw new InvalidDataException($"The APK has no {AndroidManifest.EntryName}");
                var minSdkVersion = AndroidManifest.GetMinSdkVersion(input.ReadContent(manifestEntry, AndroidManifest.MaxSize));
                var plan = await CreatePlanAsync(signFileRequest, minSdkVersion);
                await SignAsync(input, outputFileName, outputSignatureFileName, plan, minSdkVersion, cancellationToken);
            }

            return new SignFileResponse(successResult, string.Empty,
            [
                new SignFileResponseFileInfo(signFileRequest.OriginalFileName, outputFileName),
                new SignFileResponseFileInfo(signFileRequest.OriginalFileName + ".idsig", outputSignatureFileName)
            ]);
        }
        catch
        {
            File.Delete(outputFileName);
            File.Delete(outputSignatureFileName);
            throw;
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> IsFileSignedAsync(string inputFileName, CancellationToken cancellationToken)
    {
        using var input = new ZipReader(inputFileName);
        return ValueTask.FromResult(ApkSigningBlock.IsSigned(input.TryReadBeforeCentralDirectory) ||
                                    input.Entries.Any(e => JarSignature.IsSignatureFile(e.Name)) &&
                                    input.Entries.Any(e => JarSignature.IsSignatureBlock(e.Name)));
    }

    private static async Task<ApkSigningPlan> CreatePlanAsync(SignFileRequest request, int minSdkVersion)
    {
        var signer = new ApkSignerKey(await request.Certificate.Value, await request.PrivateKey.Value);
        if (request.AndroidRotation is not { } rotation)
        {
            return ApkSigningPlan.Create(signer);
        }

        if (rotation.PreviousSigners.Count == 0)
        {
            // Without them the devices would reject the app as update.
            throw new InvalidOperationException("The previous certificates of the rotation are missing");
        }

        var previousSigners = new List<ApkSignerKey>();
        foreach (var previous in rotation.PreviousSigners)
        {
            previousSigners.Add(new ApkSignerKey(await previous.Certificate.Value, await previous.PrivateKey.Value));
        }

        var lineage = string.IsNullOrEmpty(rotation.LineageFile) ? null : SigningCertificateLineage.ReadFile(rotation.LineageFile);
        return ApkSigningPlan.Create(signer, previousSigners, lineage, rotation.MinSdkVersion, minSdkVersion);
    }

    private static async Task SignAsync(ZipReader input, string outputFileName, string outputSignatureFileName,
        ApkSigningPlan plan, int minSdkVersion, CancellationToken cancellationToken)
    {
        await using var output = new FileStream(outputFileName, FileMode.Create, FileAccess.ReadWrite, FileShare.Read);
        var writer = new ZipWriter(output);
        await WriteEntriesAsync(input, writer, plan.Oldest, minSdkVersion, cancellationToken);

        writer.WriteRaw(new byte[(ApkSigningBlock.Alignment - writer.Position % ApkSigningBlock.Alignment) % ApkSigningBlock.Alignment]);
        await output.FlushAsync(cancellationToken);

        var signingBlockOffset = writer.Position;
        var directory = writer.EncodeDirectory();
        if (writer.IsZip64Required(signingBlockOffset + MaxSigningBlockSize, directory.Length))
        {
            throw new NotSupportedException("Android does not support APKs with more than 65534 files or a size of 4 GB");
        }

        byte[] EncodeEnd(long directoryOffset) => writer.EncodeEnd(directoryOffset, directory.Length, input.Comment);

        var digests = new Dictionary<HashAlgorithmName, byte[]>();
        byte[] GetContentDigest(HashAlgorithmName hashAlgorithm)
        {
            if (!digests.TryGetValue(hashAlgorithm, out var digest))
            {
                digest = ApkContentDigest.ComputeChunked(output.SafeFileHandle, signingBlockOffset, directory,
                    EncodeEnd(signingBlockOffset), hashAlgorithm, cancellationToken);
                digests.Add(hashAlgorithm, digest);
            }

            return digest;
        }

        var signingBlock = ApkSigningBlock.Create(plan, GetContentDigest);
        writer.WriteRaw(signingBlock);
        writer.WriteRaw(directory);
        writer.WriteRaw(EncodeEnd(signingBlockOffset + signingBlock.Length));
        await output.FlushAsync(cancellationToken);

        await File.WriteAllBytesAsync(outputSignatureFileName,
            ApkSignatureV4.Create(output.SafeFileHandle, plan, GetContentDigest, cancellationToken), cancellationToken);
    }

    /// <summary>
    /// Writes all files including the v1 signature.
    /// </summary>
    private static async Task WriteEntriesAsync(ZipReader input, ZipWriter writer, ApkSignerKey signer, int minSdkVersion,
        CancellationToken cancellationToken)
    {
        var hashAlgorithm = GetV1HashAlgorithm(signer, minSdkVersion);
        var entries = input.GetEntriesByOffset(e => !IsApkSignatureRelated(e.Name) && !ObsoleteEntries.Contains(e.Name));
        var digests = new List<KeyValuePair<string, byte[]>>(entries.Count);
        foreach (var entry in entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!entry.IsDirectory)
            {
                using var content = input.OpenContent(entry);
                digests.Add(new(entry.Name, CryptographicOperations.HashData(hashAlgorithm, content)));
            }

            writer.CopyEntry(input, entry, extra => ZipAlignment.GetAlignment(entry, extra));
        }

        var manifestEntry = input.Entries.FirstOrDefault(e => e.Name == JarSignature.ManifestName);
        var (manifest, signatureFile) = JarSignature.Create(manifestEntry == null ? null : input.ReadContent(manifestEntry, JarManifest.MaxSize),
            digests, new JarSignatureOptions
            {
                HashAlgorithm = hashAlgorithm,
                CreatedBy = JarSignature.CreatedBy,
                IsApk = true,
                ApkSchemeIds = [2, 3]
            });
        var signatureBlock = await JarSignatureBlock.CreateAsync(signatureFile, signer.Certificate, [], signer.PrivateKey,
            hashAlgorithm, null, cancellationToken);

        var (date, time) = ZipEntry.GetNewestTimestamp(entries);
        var signaturePath = JarSignature.GetSignaturePath(signer.Certificate);
        writer.AddEntry(signaturePath + ".SF", signatureFile, date, time);
        writer.AddEntry(signaturePath + JarSignatureBlock.GetExtension(signer.Certificate), signatureBlock, date, time);
        writer.AddEntry(JarSignature.ManifestName, manifest, date, time);
    }

    /// <remarks>Android is case-sensitive regarding the folder name, unlike Java.</remarks>
    private static bool IsApkSignatureRelated(string entryName) =>
        entryName.StartsWith(JarSignature.MetaInf, StringComparison.Ordinal) && JarSignature.IsSignatureRelated(entryName);

    private static HashAlgorithmName GetV1HashAlgorithm(ApkSignerKey signer, int minSdkVersion) =>
        JarSignatureBlock.GetExtension(signer.Certificate) switch
        {
            ".EC" when minSdkVersion < 18 => throw new NotSupportedException(
                $"ECDSA certificates are only supported for apps with minSdkVersion 18 and higher, but it is {minSdkVersion}"),
            ".RSA" when minSdkVersion < 18 => HashAlgorithmName.SHA1,
            ".DSA" when minSdkVersion < 21 => HashAlgorithmName.SHA1,
            _ => HashAlgorithmName.SHA256
        };
}
