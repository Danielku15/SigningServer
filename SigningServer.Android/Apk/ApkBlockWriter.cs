using System;
using System.IO;

namespace SigningServer.Android.Apk;

/// <summary>
/// Writes the little-endian, length-prefixed structures used by the APK signature formats.
/// </summary>
internal sealed class ApkBlockWriter
{
    private readonly MemoryStream _data = new();
    private readonly BinaryWriter _writer;

    public ApkBlockWriter() => _writer = new BinaryWriter(_data);

    public ApkBlockWriter Int32(int value)
    {
        _writer.Write(value);
        return this;
    }

    public ApkBlockWriter Int64(long value)
    {
        _writer.Write(value);
        return this;
    }

    public ApkBlockWriter Byte(byte value)
    {
        _writer.Write(value);
        return this;
    }

    public ApkBlockWriter Raw(ReadOnlySpan<byte> value)
    {
        _writer.Write(value);
        return this;
    }

    /// <summary>
    /// Writes the data with its length in front.
    /// </summary>
    public ApkBlockWriter Prefixed(ReadOnlySpan<byte> value) => Int32(value.Length).Raw(value);

    /// <summary>
    /// Writes a nested structure with its length in front.
    /// </summary>
    public ApkBlockWriter Prefixed(Action<ApkBlockWriter> write)
    {
        var nested = new ApkBlockWriter();
        write(nested);
        return Prefixed(nested.ToArray());
    }

    public byte[] ToArray()
    {
        _writer.Flush();
        return _data.ToArray();
    }
}
