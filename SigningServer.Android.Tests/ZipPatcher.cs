using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using System.Text;
using SigningServer.Android.Zip;

namespace SigningServer.Android.Tests;

/// <summary>
/// Creates archives which are not produced by regular tools.
/// </summary>
internal static class ZipPatcher
{
    /// <summary>
    /// Overwrites bytes of the local file header.
    /// </summary>
    public static void PatchLocalHeader(string path, string entryName, int offset, byte[] value)
    {
        var bytes = File.ReadAllBytes(path);
        value.CopyTo(bytes, Find(path, entryName).LocalHeaderOffset + offset);
        File.WriteAllBytes(path, bytes);
    }

    /// <summary>
    /// Overwrites bytes of the central directory header.
    /// </summary>
    public static void PatchCentralHeader(string path, string entryName, int offset, byte[] value)
    {
        var bytes = File.ReadAllBytes(path);
        value.CopyTo(bytes, FindCentralHeader(bytes, entryName) + offset);
        File.WriteAllBytes(path, bytes);
    }

    /// <summary>
    /// Overwrites bytes of the end of central directory record, for archives without comment.
    /// </summary>
    public static void PatchEnd(string path, int offset, byte[] value)
    {
        var bytes = File.ReadAllBytes(path);
        value.CopyTo(bytes, bytes.Length - ZipReader.EndSize + offset);
        File.WriteAllBytes(path, bytes);
    }

    /// <summary>
    /// Adds an unknown extra field to the local file header of the entry, which has to be the last one with a higher offset
    /// than all entries which are read.
    /// </summary>
    public static void InsertLocalExtra(string path, string entryName, int size)
    {
        var entry = Find(path, entryName);
        var bytes = File.ReadAllBytes(path);
        var insertAt = (int)entry.LocalHeaderOffset + ZipReader.LocalHeaderSize + entry.NameBytes.Length;
        var extra = new byte[4 + size];
        BinaryPrimitives.WriteUInt16LittleEndian(extra, 0x9999);
        BinaryPrimitives.WriteUInt16LittleEndian(extra.AsSpan(2), (ushort)size);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan((int)entry.LocalHeaderOffset + 28), (ushort)extra.Length);

        using (var reader = new ZipReader(path))
        {
            foreach (var moved in reader.Entries.Where(e => e.LocalHeaderOffset > entry.LocalHeaderOffset))
            {
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(FindCentralHeader(bytes, moved.Name) + 42),
                    (uint)(moved.LocalHeaderOffset + extra.Length));
            }

            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(bytes.Length - ZipReader.EndSize + 16),
                (uint)(reader.CentralDirectoryOffset + extra.Length));
        }

        File.WriteAllBytes(path, [..bytes[..insertAt], ..extra, ..bytes[insertAt..]]);
    }

    private static ZipEntry Find(string path, string entryName)
    {
        using var reader = new ZipReader(path);
        return reader.Entries.Single(e => e.Name == entryName);
    }

    private static int FindCentralHeader(byte[] bytes, string entryName) =>
        bytes.AsSpan().LastIndexOf(Encoding.UTF8.GetBytes(entryName)) - ZipReader.CentralHeaderSize;
}
