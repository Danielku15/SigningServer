using System;
using System.IO;
using System.Linq;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Android.Apk;
using SigningServer.Android.Zip;

namespace SigningServer.Android.Tests;

public class AndroidManifestTest
{
    [TestCase("Unsigned-aligned.apk", 16)]
    [TestCase("Unsigned-unaligned-minsdk-24.apk", 24)]
    public void MinSdkVersion_IsRead(string file, int expected) =>
        AndroidManifest.GetMinSdkVersion(ReadManifest(file)).Should().Be(expected);

    [TestCase("AAAA", 1)]
    [TestCase("N", 23)]
    [TestCase("OMR1", 25)]
    [TestCase("Q", 27)]
    [TestCase("Tiramisu", 30)]
    [TestCase("Baklava", 34)]
    [TestCase("CinnamonBun", 35)]
    [TestCase("CANARY", 9999)]
    public void Codename_IsMappedToPreviousRelease(string codename, int expected) =>
        AndroidManifest.GetSdkVersionForCodename(codename).Should().Be(expected);

    [Test]
    public void DamagedManifest_OnlyCausesInvalidDataException()
    {
        var original = ReadManifest("Unsigned-aligned.apk");
        var random = new Random(4711);
        for (var i = 0; i < 20000; i++)
        {
            var damaged = original.ToArray();
            for (var j = random.Next(1, 4); j > 0; j--)
            {
                damaged[random.Next(random.Next(2) == 0 ? 200 : damaged.Length)] = (byte)random.Next(256);
            }

            try
            {
                AndroidManifest.GetMinSdkVersion(random.Next(5) == 0 ? damaged[..random.Next(damaged.Length)] : damaged);
            }
            catch (InvalidDataException)
            {
            }
        }
    }

    private static byte[] ReadManifest(string file)
    {
        using var reader = new ZipReader(Path.Combine(TestContext.CurrentContext.TestDirectory, "TestFiles", "unsigned", file));
        return reader.ReadContent(reader.Entries.Single(e => e.Name == AndroidManifest.EntryName));
    }
}
