using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Android.Zip;

namespace SigningServer.Android.Tests;

public class ZipReaderTest
{
    private string _root = null!;

    [SetUp]
    public void Setup() => _root = Directory.CreateTempSubdirectory("signingserver-zip-").FullName;

    [TearDown]
    public void Cleanup() => Directory.Delete(_root, true);

    [Test]
    public void Copy_WithDataDescriptorsAndComment_IsUnmodified()
    {
        var input = Path.Combine(_root, "in.zip");
        using (var output = new ForwardOnlyStream(File.Create(input)))
        using (var archive = new ZipArchive(output, ZipArchiveMode.Create) { Comment = "archive comment" })
        {
            JarBuilder.Add(archive, "a.txt", new string('a', 1000));
            JarBuilder.Add(archive, "b.txt", "b", CompressionLevel.NoCompression);
        }

        var copy = Copy(input);

        using var result = ZipFile.OpenRead(copy);
        result.Comment.Should().Be("archive comment");
        JarBuilder.ReadText(copy, "a.txt").Should().Be(new string('a', 1000));
        JarBuilder.ReadText(copy, "b.txt").Should().Be("b");
        File.ReadAllBytes(copy).Should().Equal(File.ReadAllBytes(input));
    }

    [Test]
    public void DuplicateNames_AreRejected()
    {
        var input = JarBuilder.Create(Path.Combine(_root, "in.zip"), null, archive =>
        {
            JarBuilder.Add(archive, "same.txt", "1");
            JarBuilder.Add(archive, "same.txt", "2");
        });

        FluentActions.Invoking(() => new ZipReader(input)).Should().Throw<InvalidDataException>().WithMessage("*same.txt*");
    }

    [Test]
    public void NonZipFiles_AreRejected([Values(0, 10, 100000)] int size)
    {
        var input = Path.Combine(_root, "in.zip");
        File.WriteAllBytes(input, new byte[size]);

        FluentActions.Invoking(() => new ZipReader(input)).Should().Throw<InvalidDataException>();
    }

    [Test]
    public void ContentLargerThanDeclared_IsRejected()
    {
        var input = JarBuilder.Create(Path.Combine(_root, "in.zip"), null, a => JarBuilder.Add(a, "a.txt", new string('a', 1000)));
        using var reader = new ZipReader(input);
        var entry = reader.Entries.Single() with { UncompressedSize = 999 };

        reader.Invoking(r => r.ReadContent(entry)).Should().Throw<InvalidDataException>();
    }

    [Test]
    public void DamagedFiles_OnlyCauseInvalidDataException()
    {
        var original = File.ReadAllBytes(JarBuilder.Create(Path.Combine(_root, "in.zip")));
        var random = new Random(4711);
        var damagedFile = Path.Combine(_root, "damaged.zip");
        for (var i = 0; i < 5000; i++)
        {
            var damaged = original.ToArray();
            for (var j = random.Next(1, 4); j > 0; j--)
            {
                damaged[random.Next(damaged.Length)] = (byte)(random.Next(3) == 0 ? 0xFF : random.Next(256));
            }

            File.WriteAllBytes(damagedFile, random.Next(5) == 0 ? damaged[..random.Next(damaged.Length)] : damaged);
            try
            {
                using var reader = new ZipReader(damagedFile);
                foreach (var entry in reader.Entries)
                {
                    reader.ReadContent(entry);
                    using var data = reader.OpenLocalRecord(entry).Data;
                    data.CopyTo(Stream.Null);
                }
            }
            catch (InvalidDataException)
            {
            }
        }
    }

    [Test, Explicit("Writes more than 8 GB")]
    public void Copy_LargerThan4Gb_CanBeRead()
    {
        var input = Path.Combine(_root, "in.zip");
        using (var archive = ZipFile.Open(input, ZipArchiveMode.Create))
        {
            using (var large = archive.CreateEntry("large.bin", CompressionLevel.NoCompression).Open())
            {
                var chunk = new byte[1 << 20];
                for (var i = 0; i < 4200; i++)
                {
                    large.Write(chunk);
                }
            }

            JarBuilder.Add(archive, "after.txt", "after 4 GB");
        }

        var copy = Copy(input);

        using var result = ZipFile.OpenRead(copy);
        result.GetEntry("large.bin")!.Length.Should().Be(4200L << 20);
        JarBuilder.ReadText(copy, "after.txt").Should().Be("after 4 GB");
        JarBuilder.ReadText(copy, "new.txt").Should().Be("new");
        ReferenceTools.JarList(copy).Should().Contain("after.txt").And.Contain("new.txt");
    }

    private string Copy(string input)
    {
        var path = Path.Combine(_root, "copy.zip");
        using var reader = new ZipReader(input);
        using var output = File.Create(path);
        var writer = new ZipWriter(output);
        foreach (var entry in reader.Entries)
        {
            writer.CopyEntry(reader, entry);
        }

        if (new FileInfo(input).Length > uint.MaxValue)
        {
            writer.AddEntry("new.txt", Encoding.UTF8.GetBytes("new"), 0x3a21, 0);
        }

        writer.Finish(reader.Comment);
        return path;
    }

    private sealed class ForwardOnlyStream(Stream inner) : Stream
    {
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
