using System;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace SigningServer.Android.Apk;

/// <summary>
/// Creates the separate signature file (<c>.idsig</c>) of the APK Signature Scheme v4, which is used for incremental
/// installations through <c>adb</c>.
/// </summary>
/// <remarks>
/// Follows the Android Open Source Project (https://android.googlesource.com/platform/tools/apksig),
/// Copyright (C) 2016 The Android Open Source Project, licensed under the Apache License, Version 2.0.
/// </remarks>
internal static class ApkSignatureV4
{
    private const int Version = 2;
    private const int HashAlgorithmSha256 = 1;
    private const byte Log2BlockSize = 12;
    private const int IdV31 = 0x1b93ad61;
    private const int MaxSigningInfosSize = 7168;

    /// <summary>
    /// Creates the content of the signature file.
    /// </summary>
    /// <param name="apk">The completely signed APK.</param>
    /// <param name="plan">The signers used for the APK.</param>
    /// <param name="getContentDigest">Provides the digest used in the v3 signatures of the APK.</param>
    /// <param name="cancellationToken">A token to support cancellation.</param>
    public static byte[] Create(SafeFileHandle apk, ApkSigningPlan plan, Func<HashAlgorithmName, byte[]> getContentDigest,
        CancellationToken cancellationToken)
    {
        var fileSize = System.IO.RandomAccess.GetLength(apk);
        var (tree, rootHash) = ApkContentDigest.ComputeVerityTree(apk, cancellationToken);
        byte[] SigningInfo(ApkSignerKey key) => CreateSigningInfo(key, getContentDigest(key.Algorithm.HashAlgorithm), fileSize, rootHash);

        var signingInfos = new ApkBlockWriter().Raw(SigningInfo(plan.V3.Key));
        if (plan.V31 != null)
        {
            signingInfos.Int32(IdV31).Prefixed(SigningInfo(plan.V31.Key));
        }

        var encodedSigningInfos = signingInfos.ToArray();
        if (encodedSigningInfos.Length > MaxSigningInfosSize)
        {
            throw new NotSupportedException("The certificates are too large for an APK Signature Scheme v4 signature");
        }

        return new ApkBlockWriter()
            .Int32(Version)
            .Prefixed(w => WriteHashingInfo(w, rootHash))
            .Prefixed(encodedSigningInfos)
            .Prefixed(tree)
            .ToArray();
    }

    private static byte[] CreateSigningInfo(ApkSignerKey key, byte[] apkDigest, long fileSize, byte[] rootHash)
    {
        var certificate = key.Certificate.RawData;
        var signedContent = new ApkBlockWriter().Int64(fileSize);
        WriteHashingInfo(signedContent, rootHash);
        var signedData = signedContent.Prefixed(apkDigest).Prefixed(certificate).Int32(0).ToArray();

        // Unlike everywhere else, the length includes the length field.
        var signature = key.Sign(new ApkBlockWriter().Int32(signedData.Length + 4).Raw(signedData).ToArray());
        return new ApkBlockWriter()
            .Prefixed(apkDigest)
            .Prefixed(certificate)
            .Int32(0)
            .Prefixed(key.EncodedPublicKey)
            .Int32(key.Algorithm.Id)
            .Prefixed(signature)
            .ToArray();
    }

    private static void WriteHashingInfo(ApkBlockWriter writer, byte[] rootHash) =>
        writer.Int32(HashAlgorithmSha256).Byte(Log2BlockSize).Int32(0).Prefixed(rootHash);
}
