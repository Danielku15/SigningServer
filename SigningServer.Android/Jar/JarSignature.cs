using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SigningServer.Android.Jar;

/// <summary>
/// Creates the manifest and signature file of signed JARs, which is also the APK Signature Scheme v1.
/// </summary>
/// <remarks>
/// The APK specific behavior follows <c>V1SchemeSigner</c> of the Android Open Source Project
/// (https://android.googlesource.com/platform/tools/apksig), Copyright (C) 2016 The Android Open Source Project,
/// licensed under the Apache License, Version 2.0.
/// </remarks>
internal static class JarSignature
{
    public const string MetaInf = "META-INF/";
    public const string ManifestName = MetaInf + "MANIFEST.MF";

    /// <summary>The value of the <c>Created-By</c> attribute in signature files.</summary>
    public static readonly string CreatedBy =
        typeof(JarSignature).Assembly.GetName().Version!.ToString(3) + " (SigningServer)";

    private static readonly string[] SignatureBlockExtensions = [".RSA", ".DSA", ".EC"];

    /// <summary>
    /// Whether the entry is the signature file listing the signed content.
    /// </summary>
    public static bool IsSignatureFile(string entryName) =>
        IsDirectlyInMetaInf(entryName) && entryName.EndsWith(".SF", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether the entry contains the cryptographic signature of a signature file.
    /// </summary>
    public static bool IsSignatureBlock(string entryName) =>
        IsDirectlyInMetaInf(entryName) &&
        SignatureBlockExtensions.Any(e => entryName.EndsWith(e, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Whether the entry belongs to the signature itself and therefore can't be part of the signed content.
    /// </summary>
    public static bool IsSignatureRelated(string entryName) =>
        entryName.Equals(ManifestName, StringComparison.OrdinalIgnoreCase) ||
        IsSignatureFile(entryName) || IsSignatureBlock(entryName) ||
        IsDirectlyInMetaInf(entryName) && entryName.AsSpan(MetaInf.Length).StartsWith("SIG-", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Creates the manifest and the signature file.
    /// </summary>
    /// <param name="sourceManifest">The existing manifest of the file, if any.</param>
    /// <param name="entryDigests">The digests of all files to sign in the order of the archive.</param>
    /// <param name="options">The options of the signature.</param>
    public static (byte[] Manifest, byte[] SignatureFile) Create(byte[]? sourceManifest,
        IReadOnlyCollection<KeyValuePair<string, byte[]>> entryDigests, JarSignatureOptions options)
    {
        var manifest = sourceManifest == null ? new JarManifest() : JarManifest.Parse(sourceManifest);
        var digestAttribute = GetDigestAttributeName(options.HashAlgorithm);
        if (options.IsApk)
        {
            manifest.Main.SortByName();
            manifest.Sections.Clear();
            entryDigests = entryDigests.OrderBy(e => e.Key, StringComparer.Ordinal).ToList();
        }

        RemoveExistingDigests(manifest, entryDigests.Select(e => e.Key));
        foreach (var (name, digest) in entryDigests)
        {
            if (name.AsSpan().ContainsAny('\r', '\n', '\0'))
            {
                throw new InvalidDataException("File names with line breaks or null characters can't be signed");
            }

            if (!manifest.Sections.TryGetValue(name, out var section))
            {
                manifest.Sections.Add(name, section = new JarManifestSection());
            }

            section.Set(digestAttribute, Convert.ToBase64String(digest));
        }

        var main = manifest.EncodeMain("Manifest-Version");
        var sections = manifest.Sections
            .Select(s => new KeyValuePair<string, byte[]>(s.Key, JarManifest.EncodeSection(s.Key, s.Value)))
            .ToList();

        using var manifestBytes = new MemoryStream();
        manifestBytes.Write(main);
        sections.ForEach(s => manifestBytes.Write(s.Value));

        var encodedManifest = manifestBytes.ToArray();
        return (encodedManifest, CreateSignatureFile(encodedManifest, main, sections, options));
    }

    /// <summary>
    /// Gets the path of the signature file and block without extension.
    /// </summary>
    public static string GetSignaturePath(X509Certificate2 certificate)
    {
        var name = OperatingSystem.IsWindows() ? certificate.FriendlyName : "";
        if (string.IsNullOrEmpty(name))
        {
            name = certificate.GetNameInfo(X509NameType.SimpleName, false);
        }

        // The JAR specification allows only these characters and up to 8 of them.
        var safeName = string.Concat(name.ToUpperInvariant().Take(8)
            .Select(c => char.IsAsciiLetterUpper(c) || char.IsAsciiDigit(c) || c is '-' or '_' ? c : '_'));
        return MetaInf + (safeName.Length == 0 ? "SIGNER" : safeName);
    }

    private static byte[] CreateSignatureFile(byte[] manifest, byte[] manifestMain,
        List<KeyValuePair<string, byte[]>> manifestSections, JarSignatureOptions options)
    {
        string Digest(byte[] data) => Convert.ToBase64String(CryptographicOperations.HashData(options.HashAlgorithm, data));

        var digestAttribute = GetDigestAttributeName(options.HashAlgorithm);
        var signatureFile = new JarManifest();
        signatureFile.Main.Set("Created-By", options.CreatedBy);
        signatureFile.Main.Set(digestAttribute + "-Manifest", Digest(manifest));
        if (options.IsApk)
        {
            if (options.ApkSchemeIds.Count > 0)
            {
                // Allows Android to detect that the signatures of the newer schemes were removed.
                signatureFile.Main.Set("X-Android-APK-Signed", string.Join(", ", options.ApkSchemeIds));
            }
        }
        else
        {
            signatureFile.Main.Set(digestAttribute + "-Manifest-Main-Attributes", Digest(manifestMain));
        }

        using var output = new MemoryStream();
        output.Write(signatureFile.EncodeMain("Signature-Version"));
        foreach (var (name, content) in manifestSections)
        {
            var section = new JarManifestSection();
            section.Set(digestAttribute, Digest(content));
            output.Write(JarManifest.EncodeSection(name, section));
        }

        if (output.Length % 1024 == 0)
        {
            // Android up to 1.6 fails to read signature files with a multiple of 1024 bytes.
            output.Write("\r\n"u8);
        }

        return output.ToArray();
    }

    private static void RemoveExistingDigests(JarManifest manifest, IEnumerable<string> entryNames)
    {
        var entries = entryNames.ToHashSet(StringComparer.Ordinal);
        foreach (var (name, section) in manifest.Sections.ToList())
        {
            section.RemoveAll(a => a.EndsWith("-Digest", StringComparison.OrdinalIgnoreCase) ||
                                   a.Contains("-Digest-", StringComparison.OrdinalIgnoreCase));
            if (section.Attributes.Count == 0 && !entries.Contains(name))
            {
                manifest.Sections.Remove(name);
            }
        }
    }

    private static string GetDigestAttributeName(HashAlgorithmName hashAlgorithm) =>
        hashAlgorithm == HashAlgorithmName.SHA1 ? "SHA1-Digest" : hashAlgorithm.Name!.Insert(3, "-") + "-Digest";

    private static bool IsDirectlyInMetaInf(string entryName) =>
        entryName.StartsWith(MetaInf, StringComparison.OrdinalIgnoreCase) && entryName.IndexOf('/', MetaInf.Length) < 0;
}

internal sealed record JarSignatureOptions
{
    /// <summary>The hash algorithm for the file digests and the signature.</summary>
    public required HashAlgorithmName HashAlgorithm { get; init; }

    public required string CreatedBy { get; init; }

    /// <summary>
    /// Whether an APK is signed. APKs use the manifest layout of <c>apksigner</c>, which drops all existing
    /// information about individual files. JARs keep them as they influence the runtime (e.g. sealed packages).
    /// </summary>
    public bool IsApk { get; init; }

    /// <summary>The IDs of the additional signature schemes used for an APK.</summary>
    public IReadOnlyList<int> ApkSchemeIds { get; init; } = [];
}
