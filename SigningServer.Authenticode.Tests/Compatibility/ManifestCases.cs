using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Xml;
using NUnit.Framework;
using SigningServer.Authenticode.Timestamps;
using SigningServer.ClickOnce;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// A ClickOnce manifest which is signed by Windows and by SigningServer.
/// </summary>
internal sealed partial record ManifestCase(string Name, string Extension, Func<string> Create)
{
    private static readonly HttpClient Client = new();

    public CompatibilityCertificate Certificate { get; init; } = CompatibilityCertificate.Rsa;
    public bool HasTimestamp { get; init; }

    public static IReadOnlyList<ManifestCase> All { get; } =
    [
        .. from extension in new[] { "application", "exe.manifest" }
        from certificate in CompatibilityCertificate.All
        where certificate.PrivateKey is RSA
        from hasTimestamp in new[] { false, true }
        select new ManifestCase($"{extension} {certificate.Name}{(hasTimestamp ? " timestamp" : "")}", extension, () => Read($"unsigned/Unsigned.{extension}"))
        {
            Certificate = certificate, HasTimestamp = hasTimestamp
        },
        new("application signed", "application", () => Read("signed/Signed.application")),
        new("exe.manifest signed", "exe.manifest", () => Read("signed/Signed.exe.manifest")),
        new("application CR LF", "application", () => Read("unsigned/Unsigned.application").Replace("\n", "\r\n")),
        new("application special characters", "application", () => Read("unsigned/Unsigned.application").Replace("</asmv1:assembly>",
            "<!-- a & b --><?pi x?>\n\t<x a=\"1&#xA;2 &lt;&quot;\" b='\"'>&#x9; &amp; <![CDATA[<c>]]> \u00FC</x></asmv1:assembly>"))
    ];

    public string BaselineName => $"clickonce {Name}";

    public override string ToString() => Name;

    public string Sign(string? timestampServer) => Task.Run(async () =>
    {
        var manifest = new XmlDocument { PreserveWhitespace = true };
        manifest.LoadXml(Create());
        var signer = new ManifestSigner(Certificate.Certificate, (RSA)Certificate.PrivateKey, Certificate == CompatibilityCertificate.SelfSigned ? [] : CompatibilityCertificate.Issuers)
        {
            TimestampServer = HasTimestamp ? new Rfc3161TimestampServer(Client, new Uri(timestampServer!)) : null
        };
        await signer.SignAsync(manifest, default);
        return manifest.OuterXml;
    }).GetAwaiter().GetResult();

    /// <summary>
    /// Gets the text without the timestamps, for which Windows uses the older protocol, and without the XML declaration, which Windows does not always keep.
    /// </summary>
    public static string Normalize(string manifest) =>
        Timestamp().Replace(Declaration().Replace(manifest.TrimStart('\uFEFF').ReplaceLineEndings("\n"), "").Trim(), "$1");

    /// <summary>
    /// Reads a file with the same line breaks on all systems.
    /// </summary>
    private static string Read(string name) =>
        File.ReadAllText(Path.Combine(TestContext.CurrentContext.TestDirectory, "TestFiles", name), Encoding.UTF8).ReplaceLineEndings("\n");

    [GeneratedRegex(@"^<\?xml.*?\?>")]
    private static partial Regex Declaration();

    [GeneratedRegex("(<as:Timestamp[^>]*>)[^<]*")]
    private static partial Regex Timestamp();
}
