using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using SigningServer.Authenticode.Catalogs;
using SigningServer.Authenticode.Formats;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// The test matrix. The first part combines all algorithms, certificates and timestamps for one file per format, the second one covers the variants of each format.
/// </summary>
internal static class SigningCases
{
    private static readonly HashAlgorithmName[] HashAlgorithms = [HashAlgorithmName.SHA1, HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512];

    public static IReadOnlyList<SigningCase> All { get; } =
    [
        .. Algorithms(), .. Extensions(), .. Images(), .. Catalogs(), .. Cabinets(), .. Installers(), .. Scripts(), .. Packages(), .. EncryptedPackages()
    ];

    public static IEnumerable<TestCaseData> AsTestCases() => All.Select(c => new TestCaseData(c).SetArgDisplayNames(c.Name));

    /// <summary>
    /// The files which represent their format. Packages can only be signed with the hash algorithm with which they were created.
    /// </summary>
    public static Func<byte[]>? GetRepresentative(string extension, HashAlgorithmName hashAlgorithm) => extension switch
    {
        "exe" or "dll" or "sys" or "arx" or "cat" or "cab" or "msi" => () => Repository($"unsigned/Unsigned.{extension}"),
        "ps1" or "psm1" => () => Encoding.ASCII.GetBytes("Write-Output 'x'\r\nExit 0\r\n"),
        "msix" or "appx" or "emsix" or "eappx" when hashAlgorithm != HashAlgorithmName.SHA1 =>
            () => Compatibility($"Package{(hashAlgorithm == HashAlgorithmName.SHA256 ? "" : "-" + hashAlgorithm)}.{(extension[0] == 'e' ? "emsix" : "msix")}"),
        "msixbundle" or "appxbundle" when hashAlgorithm == HashAlgorithmName.SHA256 => () => Compatibility("Bundle.msixbundle"),
        "emsixbundle" or "eappxbundle" when hashAlgorithm == HashAlgorithmName.SHA256 => () => Compatibility("Bundle.emsixbundle"),
        _ => null
    };

    private static IEnumerable<SigningCase> Algorithms() =>
        from extension in new[] { "exe", "cat", "cab", "msi", "ps1", "msix", "msixbundle", "emsix", "emsixbundle" }
        from hashAlgorithm in extension == "exe" ? HashAlgorithms.Prepend(HashAlgorithmName.MD5) : HashAlgorithms
        let create = GetRepresentative(extension, hashAlgorithm)
        where create != null
        from certificate in CompatibilityCertificate.All
        where hashAlgorithm != HashAlgorithmName.MD5 || certificate.PrivateKey is RSA
        from hasTimestamp in new[] { false, true }
        select new SigningCase($"{extension} {hashAlgorithm} {certificate.Name}{(hasTimestamp ? " timestamp" : "")}", extension, create)
        {
            HashAlgorithm = hashAlgorithm, Certificate = certificate, HasTimestamp = hasTimestamp
        };

    /// <summary>
    /// Further extensions of the same formats.
    /// </summary>
    private static IEnumerable<SigningCase> Extensions() =>
        from extension in new[] { "dll", "sys", "arx", "psm1", "appx", "appxbundle", "eappx", "eappxbundle" }
        from hasTimestamp in new[] { false, true }
        select new SigningCase($"{extension}{(hasTimestamp ? " timestamp" : "")}", extension, GetRepresentative(extension, HashAlgorithmName.SHA256)!) { HasTimestamp = hasTimestamp };

    private static IEnumerable<SigningCase> Images()
    {
        yield return Image("32 bit", new TestImage());
        yield return Image("64 bit", new TestImage { Is64Bit = true });
        for (var overlay = 1; overlay <= 8; overlay++)
        {
            yield return Image($"overlay {overlay}", new TestImage { Overlay = overlay });
        }

        yield return Image("gap between sections", new TestImage { Gap = 16 });
        yield return Image("5 directories", new TestImage { DirectoryCount = 5 });
        yield return Image("4 directories", new TestImage { DirectoryCount = 4 });
        yield return Image("incomplete section", new TestImage { MissingSectionBytes = 1 });
        yield return new SigningCase("exe checksum", "exe", () => Change(new TestImage().ToArray(), new TestImage().ChecksumOffset, 0x12));
        yield return new SigningCase("exe signed", "exe", () => Repository("signed/Signed.exe"));
        yield return new SigningCase("exe signed with other data behind the signature", "exe", () => [.. Repository("signed/Signed.exe"), .. new byte[8]]);
        yield return new SigningCase("exe no image", "exe", () => Encoding.ASCII.GetBytes("MZ is no image, but it is long enough to have a header of 64 bytes and more"));

        static SigningCase Image(string name, TestImage image) => new($"exe {name}", "exe", image.ToArray);
    }

    private static IEnumerable<SigningCase> Catalogs()
    {
        yield return new SigningCase("cat signed", "cat", () => Repository("signed/Signed.cat"));
        yield return new SigningCase("cat with attributes", "cat", () =>
        {
            var catalog = new CatalogBuilder();
            catalog.AddImage(new MemoryStream(new TestImage().ToArray()));
            catalog.AddImage(new MemoryStream(new TestImage { Is64Bit = true }.ToArray()));
            catalog.AddAttribute("OSAttr", "2:10.0");
            var signed = FormatTester.Rsa.SignAsync(catalog.Build(new DateTimeOffset(2025, 6, 1, 0, 0, 0, TimeSpan.Zero)), default).GetAwaiter().GetResult();
            return new FormatTester(new CatalogFormat()).RemoveSignature(signed);
        });
        yield return new SigningCase("cat no catalog", "cat", () => "no catalog"u8.ToArray());
    }

    private static IEnumerable<SigningCase> Cabinets()
    {
        yield return Cabinet("minimal", new TestCabinet());
        foreach (var size in new[] { 0, 4, 100, 6144 })
        {
            yield return Cabinet($"reserve {size}", new TestCabinet { Reserve = new byte[size] });
        }

        yield return Cabinet("reserve 20", new TestCabinet { Reserve = new byte[20] }) with
        {
            Deviation = Deviation.WindowsRefuses, Reason = "Windows takes the empty area for the place of an existing signature"
        };

        yield return Cabinet("folder reserve", new TestCabinet { Reserve = [], FolderReserve = [1, 2, 3, 4] });
        yield return Cabinet("data reserve", new TestCabinet { Reserve = [], DataReserveSize = 4 });
        yield return Cabinet("next cabinet", new TestCabinet { NextCabinet = "next.cab" });
        yield return Cabinet("second of a set", new TestCabinet { CabinetIndex = 1 });
        yield return Cabinet("gap", new TestCabinet { Gap = 8 });
        yield return Cabinet("long name", new TestCabinet { FileName = new string('n', 255) });
        yield return new SigningCase("cab signed", "cab", () => Repository("signed/Signed.cab"));
        yield return new SigningCase("cab data behind the cabinet", "cab", () => [.. new TestCabinet().ToArray(), 1, 2, 3]);

        static SigningCase Cabinet(string name, TestCabinet cabinet) => new($"cab {name}", "cab", cabinet.ToArray);
    }

    /// <remarks>
    /// Packages with an empty storage are missing, because Windows crashes or writes different results for them.
    /// </remarks>
    private static IEnumerable<SigningCase> Installers()
    {
        const long time = 0x01DC00000000AA00;
        TestCompoundFile a = new("a", "content of a"u8.ToArray()), empty = new("empty", []), large = new("large", TestPackage.CreateContent(20000));
        var storage = new TestCompoundFile("S") { ClassId = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray(), State = 3, Created = time, Modified = time, Children = [new("inner", [1, 2, 3])] };
        foreach (var sectorSize in new[] { 512, 4096 })
        {
            yield return Installer($"streams and storages, sectors of {sectorSize}", TestCompoundFile.CreatePackage(a, empty, large, storage), sectorSize);
        }

        yield return Installer("names which are prefixes", TestCompoundFile.CreatePackage(new("A", [1]), new("AB", [2]), new("B", [3]), new("\u0100", [4])));
        yield return Installer("names in front of the signature", TestCompoundFile.CreatePackage(new("\u0005A", [1]), new("\u0001", [2]), a));
        yield return Installer("nested storages", TestCompoundFile.CreatePackage(a, storage with { Children = [new("T") { State = 1, Children = [new("deep", [1])] }, new("i", [2])] }));
        yield return Installer("other class id", new("Root Entry") { ClassId = new byte[16], Children = [a] });
        yield return new SigningCase("msi signed", "msi", () => Repository("signed/Signed.msi"));

        static SigningCase Installer(string name, TestCompoundFile file, int sectorSize = 512) => new($"msi {name}", "msi", () => file.ToArray(sectorSize));
    }

    private static IEnumerable<SigningCase> Scripts()
    {
        const string text = "Write-Output 'x'";
        const string umlaut = "# \u00FC\r\nExit 0";
        foreach (var (name, end) in new[] { ("without line break", ""), ("LF", "\n"), ("CR LF", "\r\n"), ("empty lines", "\r\n\r\n") })
        {
            yield return Script(name, Encoding.ASCII.GetBytes(text + end));
        }

        yield return Script("mixed line breaks", "a\nb\r\nc\rd"u8.ToArray());
        yield return Script("UTF-8", Encoding.UTF8.GetBytes(umlaut));
        yield return Script("UTF-8 with mark", [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(umlaut)]);
        yield return Script("UTF-16 with mark", [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(umlaut)]);
        yield return Script("UTF-16BE with mark", [0xFE, 0xFF, .. Encoding.BigEndianUnicode.GetBytes(umlaut)]);
        yield return Script("UTF-16 without mark", Encoding.Unicode.GetBytes(umlaut)) with
        {
            Deviation = Deviation.ManagedRefuses, Reason = "The encoding can only be guessed"
        };
        yield return Script("Windows-1252", Encoding.Latin1.GetBytes(umlaut));
        yield return Script("character outside of the first 32 bytes", Encoding.UTF8.GetBytes(new string('#', 40) + umlaut));
        yield return Script("two bytes", "#a"u8.ToArray());
        yield return Script("empty", []);
        yield return Script("signed", Sign("ps1", Encoding.ASCII.GetBytes(text)));
        yield return Script("incomplete signature", Sign("ps1", Encoding.ASCII.GetBytes(text))[..^30]);

        static SigningCase Script(string name, byte[] content) => new($"ps1 {name}", "ps1", () => content);
    }

    private static IEnumerable<SigningCase> Packages()
    {
        yield return new SigningCase("msix without executables", "msix", () => Compatibility("NoExecutable.msix"));
        yield return new SigningCase("msix signed", "msix", () => Sign("msix", Compatibility("Package.msix")));
        yield return new SigningCase("msixbundle signed", "msixbundle", () => Sign("msixbundle", Compatibility("Bundle.msixbundle")));
        foreach (var refused in Refused("msix", "msixbundle"))
        {
            yield return refused;
        }
    }

    private static IEnumerable<SigningCase> EncryptedPackages()
    {
        yield return new SigningCase("emsix without executables", "emsix", () => Compatibility("NoExecutable.emsix"));
        yield return new SigningCase("emsix signed", "emsix", () => Sign("emsix", Compatibility("Package.emsix")));
        yield return new SigningCase("emsixbundle signed", "emsixbundle", () => Sign("emsixbundle", Compatibility("Bundle.emsixbundle")));
        yield return new SigningCase("emsix changed content", "emsix", () => Change(Compatibility("Package.emsix"), 40000, 1))
        {
            Deviation = Deviation.ManagedRefuses, Reason = "The package could not be installed"
        };
        foreach (var refused in Refused("emsix", "emsixbundle"))
        {
            yield return refused;
        }
    }

    private static IEnumerable<SigningCase> Refused(string package, string bundle) =>
    [
        new($"{package} other publisher", package, () => Compatibility($"Package.{package}")) { Certificate = CompatibilityCertificate.OtherPublisher },
        new($"{bundle} other publisher", bundle, () => Compatibility($"Bundle.{bundle}")) { Certificate = CompatibilityCertificate.OtherPublisher },
        new($"{package} other hash algorithm", package, () => Compatibility($"Package.{package}")) { HashAlgorithm = HashAlgorithmName.SHA512 },
        new($"{package} incomplete", package, () => Compatibility($"Package.{package}")[..^1])
    ];

    private static byte[] Repository(string name) => File.ReadAllBytes(Path.Combine(TestContext.CurrentContext.TestDirectory, "TestFiles", name));

    private static byte[] Compatibility(string name) => File.ReadAllBytes(Path.Combine(TestContext.CurrentContext.TestDirectory, "Compatibility", "TestFiles", name));

    private static byte[] Sign(string extension, byte[] content) => ManagedSigner.Sign(new SigningCase("", extension, () => content) { Certificate = CompatibilityCertificate.SelfSigned }, null)!;

    private static byte[] Change(byte[] content, int offset, byte mask)
    {
        content[offset] ^= mask;
        return content;
    }
}
