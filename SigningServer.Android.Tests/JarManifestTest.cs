using System.Diagnostics;
using System.IO;
using System.Text;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Android.Jar;

namespace SigningServer.Android.Tests;

public class JarManifestTest
{
    [Test]
    public void ContinuationLinesAndAllLineEndings_AreSupported()
    {
        var manifest = Parse("Manifest-Version: 1.0\rLong: a\n b\r\n c\r\n\r\nName: x/\n y\nSealed: true\n\n\nName: z\nA: ");

        manifest.Main["long"].Should().Be("abc");
        manifest.Sections.Keys.Should().Equal("x/y", "z");
        manifest.Sections["x/y"]["Sealed"].Should().Be("true");
        manifest.Sections["z"]["A"].Should().BeEmpty();
    }

    [TestCase("a:b: c\n")]
    [TestCase("no separator\n")]
    [TestCase(" continuation\n")]
    [TestCase("A: 1\n\n continuation\n")]
    [TestCase("A: 1\n\nSealed: true\n")]
    public void MalformedManifest_IsRejected(string text) =>
        FluentActions.Invoking(() => Parse(text)).Should().Throw<InvalidDataException>();

    [Test]
    public void ProcessingTime_GrowsLinear([Values] bool continuationLines)
    {
        var text = new StringBuilder("Manifest-Version: 1.0\n");
        for (var i = 0; i < 1_000_000; i++)
        {
            text.Append(continuationLines ? " x\n" : $"A{i}: 1\n");
        }

        var stopwatch = Stopwatch.StartNew();
        Parse(text.ToString());
        stopwatch.Elapsed.TotalSeconds.Should().BeLessThan(10);
    }

    private static JarManifest Parse(string text) => JarManifest.Parse(Encoding.UTF8.GetBytes(text));
}
