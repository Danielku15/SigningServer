using System;
using System.IO;
using System.IO.Compression;
using System.Text;

namespace SigningServer.Android.Tests;

internal static class JarBuilder
{
    public const string DefaultManifest = "Manifest-Version: 1.0\r\nCreated-By: 17 (Test)\r\nMain-Class: com.example.Main\r\n\r\n";

    public static string Create(string path, string? manifest = DefaultManifest, Action<ZipArchive>? addEntries = null)
    {
        using var archive = ZipFile.Open(path, ZipArchiveMode.Create);
        if (manifest != null)
        {
            Add(archive, "META-INF/MANIFEST.MF", manifest);
        }

        if (addEntries != null)
        {
            addEntries(archive);
        }
        else
        {
            Add(archive, "com/example/Main.class", new string('a', 5000));
            Add(archive, "com/example/data.bin", "stored content", CompressionLevel.NoCompression);
        }

        return path;
    }

    public static void Add(ZipArchive archive, string name, string content, CompressionLevel level = CompressionLevel.Optimal)
    {
        var entry = archive.CreateEntry(name, level);
        entry.LastWriteTime = new DateTimeOffset(2024, 5, 6, 7, 8, 10, TimeSpan.Zero);
        using var stream = entry.Open();
        stream.Write(Encoding.UTF8.GetBytes(content));
    }

    public static string ReadText(string path, string entryName)
    {
        using var archive = ZipFile.OpenRead(path);
        using var reader = new StreamReader(archive.GetEntry(entryName)!.Open());
        return reader.ReadToEnd();
    }
}
