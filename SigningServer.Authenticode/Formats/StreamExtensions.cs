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

    /// <summary>
    /// Moves bytes within the stream. The old and the new range can overlap.
    /// </summary>
    public static void MoveRange(this Stream stream, long source, long target, long length)
    {
        if (source == target)
        {
            return;
        }

        var buffer = new byte[BufferSize];
        for (long moved = 0; moved < length;)
        {
            var count = (int)Math.Min(buffer.Length, length - moved);
            var offset = target < source ? moved : length - moved - count;
            stream.Position = source + offset;
            stream.ReadExactly(buffer, 0, count);
            stream.Position = target + offset;
            stream.Write(buffer, 0, count);
            moved += count;
        }
    }
}
