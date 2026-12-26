using System;
using System.IO;

namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// Reads a range of another stream.
/// </summary>
internal sealed class PackagePartStream(PackagePart part) : Stream
{
    private long _position;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => part.Length;

    public override long Position
    {
        get => _position;
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        part.Source.Position = part.Start + _position;
        var count = part.Source.Read(buffer[..(int)Math.Min(buffer.Length, part.Length - _position)]);
        _position += count;
        return count;
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
