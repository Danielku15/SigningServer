using System;
using System.Buffers.Binary;
using System.IO;

namespace SigningServer.Android.Apk;

/// <summary>
/// Reads the structures written by <see cref="ApkBlockWriter"/>.
/// </summary>
/// <remarks>All methods throw an <see cref="InvalidDataException"/> if there is not enough data.</remarks>
internal sealed class ApkBlockReader(byte[] data)
{
    private int _position;

    public bool IsAtEnd => _position == data.Length;
    public byte[] Remaining => data[_position..];

    public int Int32() => BinaryPrimitives.ReadInt32LittleEndian(Take(4));

    public long Int64() => BinaryPrimitives.ReadInt64LittleEndian(Take(8));

    /// <summary>
    /// Reads a structure with its length in front.
    /// </summary>
    public ApkBlockReader Prefixed() => new(Take(Int32()).ToArray());

    public ReadOnlySpan<byte> Take(long length)
    {
        if (length < 0 || length > data.Length - _position)
        {
            throw new InvalidDataException("Unexpected end of data");
        }

        _position += (int)length;
        return data.AsSpan(_position - (int)length, (int)length);
    }
}
