using System;
using System.IO;

namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// A range of bytes in a stream.
/// </summary>
internal readonly record struct PackagePart(Stream Source, long Start, long Length)
{
    private const int BufferSize = 81920;

    public static PackagePart FromBytes(byte[] bytes) => new(new MemoryStream(bytes, writable: false), 0, bytes.Length);

    /// <summary>
    /// Passes the bytes to the target in blocks, which are only valid during the call.
    /// </summary>
    public void Read(Action<ReadOnlySpan<byte>> target)
    {
        var buffer = new byte[BufferSize];
        Source.Position = Start;
        for (var remaining = Length; remaining > 0;)
        {
            var block = buffer.AsSpan(0, (int)Math.Min(buffer.Length, remaining));
            Source.ReadExactly(block);
            target(block);
            remaining -= block.Length;
        }
    }
}
