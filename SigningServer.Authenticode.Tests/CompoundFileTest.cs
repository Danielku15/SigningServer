using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.CompoundFiles;

namespace SigningServer.Authenticode.Tests;

public class CompoundFileTest
{
    private static readonly TestCompoundFile Tree = TestCompoundFile.CreatePackage(
        new("empty", []), new("small", CreateContent(100)), new("cutoff-1", CreateContent(4095)), new("cutoff", CreateContent(4096)),
        new("large", CreateContent(300_000)),
        new("Storage") { State = 5, Created = 6, Modified = 7, Children = [new("inner", CreateContent(10)), new("Deep") { Children = [new("x", [1])] }] });

    [Test]
    public void ReadsStoragesAndStreams([Values(512, 4096)] int sectorSize)
    {
        Describe(CompoundFile.Read(new MemoryStream(Tree.ToArray(sectorSize)))).Should().Equal(Describe(Tree));
    }

    [Test]
    public void ChangingTheRootStorageKeepsEverythingElse([Values(512, 4096)] int sectorSize)
    {
        using var stream = ToStream(Tree.ToArray(sectorSize));
        var file = CompoundFile.Read(stream);
        file.SetStream("new", CreateContent(5000));
        file.SetStream("small", CreateContent(20));
        file.RemoveStream("cutoff");
        file.RemoveStream("missing");
        file.Save();

        var expected = Tree with
        {
            Children = [.. Tree.Children.Where(c => c.Name is not ("small" or "cutoff")), new("new", CreateContent(5000)), new("small", CreateContent(20))]
        };
        var saved = CompoundFile.Read(stream);
        Describe(saved).Should().Equal(Describe(expected));
        saved.HasExactLength.Should().BeTrue();
    }

    [Test]
    public void FileIsNotChangedBeforeItIsSaved()
    {
        using var stream = ToStream(Tree.ToArray());

        CompoundFile.Read(stream).SetStream("new", [1]);

        stream.ToArray().Should().Equal(Tree.ToArray());
    }

    [Test]
    public void LargeFilesNeedMoreFatSectorsThanTheHeaderCanList()
    {
        using var stream = ToStream(Tree.ToArray());
        var file = CompoundFile.Read(stream);
        var content = CreateContent(7_500_000);
        file.SetStream("huge", content);
        file.Save();

        var saved = CompoundFile.Read(stream);
        saved.ReadContent(saved.FindStream("huge")!).Should().Equal(content);
        saved.HasExactLength.Should().BeTrue();
    }

    [TestCase(100, 1, 0)]
    [TestCase(13843, 109, 0)]
    [TestCase(13844, 110, 1)]
    [TestCase(20000, 158, 1)]
    public void FatSizeIncludesItsOwnSectors(int otherSectors, int fatSectors, int difatSectors)
    {
        CompoundFileWriter.GetFatSize(otherSectors, 512).Should().Be((fatSectors, difatSectors));
    }

    [Test]
    public void LastSectorCanBeCutOff()
    {
        var bytes = TestCompoundFile.CreatePackage(new TestCompoundFile("small", [1, 2, 3])).ToArray();

        var file = CompoundFile.Read(new MemoryStream(bytes[..^100]));

        file.ReadContent(file.FindStream("small")!).Should().Equal(1, 2, 3);
        file.HasExactLength.Should().BeFalse();
        CompoundFile.Read(new MemoryStream([.. bytes, 0])).HasExactLength.Should().BeFalse();
    }

    [Test]
    public void DamagedFilesAreRejected()
    {
        var bytes = Tree.ToArray();
        ShouldBeRejected([]);
        ShouldBeRejected(new byte[1024]);
        ShouldBeRejected(bytes[..^4096]);
        ShouldBeRejected(Change(bytes, 30, 10)); // sector size
        var directory = 512 * (1 + bytes[48] + 256 * bytes[49]);
        ShouldBeRejected(Change(bytes, directory + 66, 1)); // no root storage
        ShouldBeRejected(Change(bytes, directory + 128 + 66, 3)); // unknown entry type
        ShouldBeRejected(Change(bytes, directory + 128 + 64, 66)); // name too long
        ShouldBeRejected(Change(bytes, directory + 128 + 72, 1)); // entry refers to itself

        static byte[] Change(byte[] bytes, int offset, byte value)
        {
            var copy = bytes.ToArray();
            copy[offset] = value;
            return copy;
        }

        static void ShouldBeRejected(byte[] bytes)
        {
            var read = () => CompoundFile.Read(new MemoryStream(bytes));
            read.Should().Throw<InvalidDataException>();
        }
    }

    private static byte[] CreateContent(int length) => Enumerable.Range(0, length).Select(i => (byte)(i * 7 + i / 256)).ToArray();

    private static MemoryStream ToStream(byte[] bytes)
    {
        var stream = new MemoryStream();
        stream.Write(bytes);
        return stream;
    }

    private static string[] Describe(TestCompoundFile file)
    {
        return Visit("", file).Order().ToArray();

        static IEnumerable<string> Visit(string path, TestCompoundFile storage) => storage.Children.SelectMany(c =>
            c.Content != null
                ? [$"{path}/{c.Name}: {Convert.ToHexString(SHA256.HashData(c.Content))}"]
                : Visit($"{path}/{c.Name}", c).Append($"{path}/{c.Name}: {c.State} {c.Created} {c.Modified}"));
    }

    private static string[] Describe(CompoundFile file)
    {
        return Visit("", file.Root).Order().ToArray();

        IEnumerable<string> Visit(string path, CompoundFileEntry storage) => file.GetChildren(storage).SelectMany(c =>
            c.IsStream
                ? [$"{path}/{c.Name}: {Convert.ToHexString(SHA256.HashData(file.ReadContent(c)))}"]
                : Visit($"{path}/{c.Name}", c).Append(
                    $"{path}/{c.Name}: {BitConverter.ToUInt32(c.StateBits)} {BitConverter.ToInt64(c.Times)} {BitConverter.ToInt64(c.Times[8..])}"));
    }
}
