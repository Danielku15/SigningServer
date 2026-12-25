using System;
using System.IO;
using System.Security.Cryptography;

namespace SigningServer.Authenticode.Formats;

internal static class StreamExtensions
{
    private const int BufferSize = 81920;

    public static byte[] ReadBytes(this Stream stream, long offset, int count)
    {
        var bytes = new byte[count];
        stream.Position = offset;
        stream.ReadExactly(bytes);
        return bytes;
    }

    /// <summary>
    /// Adds the bytes from <paramref name="start"/> up to <paramref name="end"/> to the hash.
    /// </summary>
    public static void AppendRange(this IncrementalHash hash, Stream stream, long start, long end)
    {
        var buffer = new byte[BufferSize];
        stream.Position = start;
        while (stream.Position < end)
        {
            var part = buffer.AsSpan(0, (int)Math.Min(buffer.Length, end - stream.Position));
            stream.ReadExactly(part);
            hash.AppendData(part);
        }
    }
}
