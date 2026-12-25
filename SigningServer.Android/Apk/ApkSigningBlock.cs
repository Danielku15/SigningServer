using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SigningServer.Android.Apk;

/// <summary>
/// Creates and detects the APK Signing Block, which contains the signatures of the schemes v2, v3 and v3.1.
/// </summary>
/// <remarks>
/// Follows the Android Open Source Project (https://android.googlesource.com/platform/tools/apksig),
/// Copyright (C) 2016 The Android Open Source Project, licensed under the Apache License, Version 2.0.
/// </remarks>
internal static class ApkSigningBlock
{
    /// <summary>The required alignment of the signing block in the file, and of its size.</summary>
    public const int Alignment = 4096;

    private const int FooterSize = 24;
    private const int MaxSize = 64 * 1024 * 1024;
    private const int IdV2 = 0x7109871a;
    private const int IdV3 = unchecked((int)0xf05368c0);
    private const int IdV31 = 0x1b93ad61;
    private const int IdV32 = 0x70e1c89f;
    private const int IdPadding = 0x42726577;
    private const int AttributeStrippingProtection = unchecked((int)0xbeeff00d);
    private const int AttributeLineage = 0x3ba06f8c;
    private const int AttributeRotationMinSdkVersion = 0x559f8b02;

    private static ReadOnlySpan<byte> Magic => "APK Sig Block 42"u8;

    /// <summary>
    /// Creates the block with the signatures of all schemes.
    /// </summary>
    /// <param name="plan">The signers to use.</param>
    /// <param name="getContentDigest">Provides the digest of the APK for a hash algorithm.</param>
    public static byte[] Create(ApkSigningPlan plan, Func<HashAlgorithmName, byte[]> getContentDigest)
    {
        var pairs = new ApkBlockWriter();
        void AddPair(int id, byte[] value) => pairs.Int64(4 + value.Length).Int32(id).Raw(value);

        AddPair(IdV2, CreateV2(plan.Oldest, getContentDigest));
        if (plan.V31 != null)
        {
            AddPair(IdV31, CreateV3(plan.V31, getContentDigest, null));
        }

        AddPair(IdV3, CreateV3(plan.V3, getContentDigest, plan.V31?.MinSdkVersion));

        var encodedPairs = pairs.ToArray();
        var padding = (Alignment - (8 + encodedPairs.Length + 8 + Magic.Length) % Alignment) % Alignment;
        if (padding is > 0 and < 12)
        {
            padding += Alignment;
        }

        if (padding > 0)
        {
            AddPair(IdPadding, new byte[padding - 12]);
            encodedPairs = pairs.ToArray();
        }

        var size = encodedPairs.Length + 8 + Magic.Length;
        return new ApkBlockWriter().Int64(size).Raw(encodedPairs).Int64(size).Raw(Magic).ToArray();
    }

    /// <summary>
    /// Whether the APK has a signature in the signing block. The automatic signatures of debug builds are not considered.
    /// </summary>
    /// <param name="readBeforeCentralDirectory">
    /// Reads the given number of bytes starting at a distance to the central directory. Returns null if this is
    /// outside of the file.
    /// </param>
    public static bool IsSigned(Func<long, int, byte[]?> readBeforeCentralDirectory)
    {
        var footer = readBeforeCentralDirectory(FooterSize, FooterSize);
        if (footer == null || !footer.AsSpan(8).SequenceEqual(Magic))
        {
            return false;
        }

        var size = BitConverter.ToInt64(footer);
        if (size is < FooterSize or > MaxSize || readBeforeCentralDirectory(size, (int)size - FooterSize) is not { } pairs)
        {
            return false;
        }

        try
        {
            var reader = new ApkBlockReader(pairs);
            while (!reader.IsAtEnd)
            {
                var pair = new ApkBlockReader(reader.Take(reader.Int64()).ToArray());
                if (pair.Int32() is IdV2 or IdV3 or IdV31 or IdV32 && !IsDebugSignature(pair))
                {
                    return true;
                }
            }
        }
        catch (InvalidDataException)
        {
            // Android rejects files with a malformed signing block, so there is no signature to preserve.
        }

        return false;
    }

    private static bool IsDebugSignature(ApkBlockReader scheme)
    {
        var signedData = scheme.Prefixed().Prefixed().Prefixed();
        signedData.Prefixed();
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(signedData.Prefixed().Prefixed().Remaining);
            return certificate.GetNameInfo(X509NameType.SimpleName, false) == "Android Debug";
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static byte[] CreateV2(ApkSignerKey key, Func<HashAlgorithmName, byte[]> getContentDigest)
    {
        var signedData = new ApkBlockWriter()
            .Prefixed(w => WriteDigest(w, key, getContentDigest))
            .Prefixed(w => w.Prefixed(key.Certificate.RawData))
            // Informs older verifiers that there is a v3 signature, so that its removal can be detected.
            .Prefixed(w => w.Prefixed(a => a.Int32(AttributeStrippingProtection).Int32(3)))
            .Int32(0)
            .ToArray();
        return WrapSigner(signer => signer
            .Prefixed(signedData)
            .Prefixed(w => WriteSignature(w, key, signedData))
            .Prefixed(key.EncodedPublicKey));
    }

    private static byte[] CreateV3(ApkVersionedSigner signer, Func<HashAlgorithmName, byte[]> getContentDigest,
        int? rotationMinSdkVersion)
    {
        var key = signer.Key;
        var signedData = new ApkBlockWriter()
            .Prefixed(w => WriteDigest(w, key, getContentDigest))
            .Prefixed(w => w.Prefixed(key.Certificate.RawData))
            .Int32(signer.MinSdkVersion)
            .Int32(signer.MaxSdkVersion)
            .Prefixed(attributes =>
            {
                if (signer.Lineage != null)
                {
                    attributes.Prefixed(a => a.Int32(AttributeLineage).Raw(signer.Lineage.Encode()));
                }

                if (rotationMinSdkVersion != null)
                {
                    attributes.Prefixed(a => a.Int32(AttributeRotationMinSdkVersion).Int32(rotationMinSdkVersion.Value));
                }
            })
            .ToArray();
        return WrapSigner(w => w
            .Prefixed(signedData)
            .Int32(signer.MinSdkVersion)
            .Int32(signer.MaxSdkVersion)
            .Prefixed(s => WriteSignature(s, key, signedData))
            .Prefixed(key.EncodedPublicKey));
    }

    private static byte[] WrapSigner(Action<ApkBlockWriter> writeSigner) =>
        new ApkBlockWriter().Prefixed(signers => signers.Prefixed(writeSigner)).ToArray();

    private static void WriteDigest(ApkBlockWriter writer, ApkSignerKey key, Func<HashAlgorithmName, byte[]> getContentDigest) =>
        writer.Prefixed(w => w.Int32(key.Algorithm.Id).Prefixed(getContentDigest(key.Algorithm.HashAlgorithm)));

    private static void WriteSignature(ApkBlockWriter writer, ApkSignerKey key, byte[] signedData) =>
        writer.Prefixed(w => w.Int32(key.Algorithm.Id).Prefixed(key.Sign(signedData)));
}
