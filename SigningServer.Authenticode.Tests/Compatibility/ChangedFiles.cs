using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using FluentAssertions;
using NUnit.Framework;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// A signed file for tests which change single bytes of it.
/// </summary>
/// <param name="Name">The name of the file, which is also used in the baseline.</param>
/// <param name="Extension">The extension without dot.</param>
/// <param name="Create">Creates the signed file, which is the same on all systems.</param>
internal sealed record ChangedFiles(string Name, string Extension, Func<byte[]> Create)
{
    private const char Signed = '1';
    private const char NotSigned = '0';
    private const char InSignature = '-';
    private const int StartLength = 64;
    private const int SpreadCount = 96;

    /// <summary>The bytes in front of the list of files in a catalog are the start of the signature.</summary>
    private const int CatalogContentStart = 64;

    public static ChangedFiles[] All { get; } =
    [
        .. new[] { "exe", "cat", "cab", "ps1" }.Select(e => FromCase(e, new SigningCase("", e, SigningCases.GetRepresentative(e, HashAlgorithmName.SHA256)!))),

        // Windows ignores the entries behind the last sector in the allocation table, and in version 3 the size limit of small streams.
        FromCase("msi", new SigningCase("", "msi", SigningCases.GetRepresentative("msi", HashAlgorithmName.SHA256)!)) with { OnlySignedForWindows = 4 },
        FromCase("msi with sectors of 512", SigningCases.All.Single(c => c.Name == "msi streams and storages, sectors of 512")) with { OnlySignedForWindows = 4 },
        .. new[] { "msix", "msixbundle", "emsix", "emsixbundle" }.Select(e =>
            new ChangedFiles(e, e, () => File.ReadAllBytes(Path.Combine(TestContext.CurrentContext.TestDirectory, "Compatibility", "TestFiles", $"Signed.{e}"))))
    ];

    /// <summary>
    /// The number of changes which only SigningServer rejects. It must never accept a file which Windows rejects.
    /// </summary>
    public int OnlySignedForWindows { get; private init; }

    public string BaselineName => $"changed {Name}";

    public override string ToString() => Name;

    /// <summary>
    /// Changes the bytes at the start, bytes which are spread over the file, and appends one. Checks each file.
    /// </summary>
    /// <param name="isSigned">Checks a file.</param>
    /// <returns>
    /// One character per file. Changes of the signature itself are skipped: SigningServer only checks whether there is a signature for the content of the file,
    /// but not whether it is valid.
    /// </returns>
    public string Check(Func<byte[], bool> isSigned)
    {
        var file = Create();
        var (signatureStart, signatureEnd) = FindSignature(file);
        var results = Enumerable.Range(0, Math.Min(StartLength, file.Length))
            .Concat(Enumerable.Range(1, SpreadCount).Select(i => (int)((long)i * (file.Length - 1) / SpreadCount)))
            .Distinct()
            .Where(position => Extension != "cat" || position >= CatalogContentStart)
            .Select(position =>
            {
                if (position >= signatureStart && position < signatureEnd)
                {
                    return InSignature;
                }

                var changed = file.ToArray();
                changed[position] ^= 1;
                return ToResult(changed);
            });
        return string.Concat(results.Append(ToResult([.. file, 0])).Prepend(ToResult(file)));

        char ToResult(byte[] content) => isSigned(content) ? Signed : NotSigned;
    }

    /// <summary>
    /// Checks the results of SigningServer.
    /// </summary>
    public void ShouldMatchWindows(string managed, string windows)
    {
        managed.Should().HaveLength(windows.Length);
        var differences = managed.Zip(windows).Select((result, index) => (Managed: result.First, Windows: result.Second, Index: index)).Where(r => r.Managed != r.Windows).ToArray();
        differences.Where(d => d.Managed == Signed).Should().BeEmpty("Windows rejects these files");
        differences.Should().HaveCount(OnlySignedForWindows, "all other differences to Windows are known");
    }

    private static ChangedFiles FromCase(string name, SigningCase signingCase) => new(name, signingCase.Extension, () => ManagedSigner.Sign(signingCase, null)!);

    private (int Start, int End) FindSignature(byte[] file)
    {
        switch (Extension)
        {
            case "ps1":
                return (file.AsSpan().IndexOf("# SIG # Begin"u8), file.Length);
            case "msix" or "msixbundle":
                return (file.AsSpan().LastIndexOf("PK\u0003\u0004"u8), file.AsSpan().LastIndexOf("PK\u0006\u0006"u8));
            case "emsix" or "emsixbundle":
                // The catalog in front of the signature has a signature of its own.
                return ((int)(BitConverter.ToInt64(file, 14) + BitConverter.ToInt64(file, 22)), file.Length);
            case "cat":
                var catalog = new SignedCms();
                catalog.Decode(file);
                return (file.AsSpan().IndexOf(catalog.ContentInfo.Content) + catalog.ContentInfo.Content.Length, file.Length);
            case "exe" or "cab":
                return (FindSignedData(), file.Length); // including the padding
            default:
                var start = FindSignedData();
                return (start, start + 4 + (file[start + 2] << 8 | file[start + 3]));
        }

        // The DER encoding starts with a tag, three bytes for the length and the type SignedData.
        int FindSignedData() => file.AsSpan().IndexOf<byte>([0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]) - 4;
    }
}
