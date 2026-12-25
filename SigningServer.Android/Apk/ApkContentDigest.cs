using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace SigningServer.Android.Apk;

/// <summary>
/// Computes digests over whole files in parallel.
/// </summary>
/// <remarks>https://source.android.com/docs/security/features/apksigning/v2#integrity-protected-contents</remarks>
internal static class ApkContentDigest
{
    private const int ChunkSize = 1024 * 1024;
    private const int PageSize = 4096;

    /// <summary>
    /// Computes the digest of an APK as it is used by the APK Signature Schemes v2 and v3.
    /// </summary>
    /// <param name="file">The file containing everything in front of the signing block.</param>
    /// <param name="contentLength">The number of bytes in front of the signing block.</param>
    /// <param name="centralDirectory">The central directory.</param>
    /// <param name="end">
    /// The records after the central directory. These need to refer to the signing block as start of the central directory.
    /// </param>
    /// <param name="hashAlgorithm">The hash algorithm to use.</param>
    /// <param name="cancellationToken">A token to support cancellation.</param>
    public static byte[] ComputeChunked(SafeFileHandle file, long contentLength, byte[] centralDirectory, byte[] end,
        HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken)
    {
        var hashSize = HashSize(hashAlgorithm);
        int contentChunks = ChunkCount(contentLength), directoryChunks = ChunkCount(centralDirectory.Length);
        var chunkCount = contentChunks + directoryChunks + ChunkCount(end.Length);
        var digests = new byte[5 + chunkCount * hashSize];
        digests[0] = 0x5a;
        BinaryPrimitives.WriteInt32LittleEndian(digests.AsSpan(1), chunkCount);

        void HashChunk(int index, ReadOnlySpan<byte> chunk)
        {
            Span<byte> prefix = stackalloc byte[5];
            prefix[0] = 0xa5;
            BinaryPrimitives.WriteInt32LittleEndian(prefix[1..], chunk.Length);
            using var hash = IncrementalHash.CreateHash(hashAlgorithm);
            hash.AppendData(prefix);
            hash.AppendData(chunk);
            hash.GetHashAndReset(digests.AsSpan(5 + index * hashSize, hashSize));
        }

        ForEachChunk(file, contentLength, cancellationToken, HashChunk);
        var nextIndex = contentChunks;
        foreach (var section in new[] { centralDirectory, end })
        {
            for (var offset = 0; offset < section.Length; offset += ChunkSize)
            {
                HashChunk(nextIndex++, section.AsSpan(offset, int.Min(ChunkSize, section.Length - offset)));
            }
        }

        return CryptographicOperations.HashData(hashAlgorithm, digests);
    }

    /// <summary>
    /// Computes the fs-verity compatible Merkle tree of the file.
    /// </summary>
    /// <returns>The tree with the root page first, and the digest of the root page.</returns>
    public static (byte[] Tree, byte[] RootHash) ComputeVerityTree(SafeFileHandle file, CancellationToken cancellationToken)
    {
        var length = RandomAccess.GetLength(file);
        var level = new byte[HashedSize(length)];
        ForEachChunk(file, length, cancellationToken, (index, chunk) =>
            HashPages(chunk, level.AsSpan(index * (ChunkSize / PageSize) * SHA256.HashSizeInBytes)));

        var tree = level;
        while (level.Length > PageSize)
        {
            var parent = new byte[HashedSize(level.Length)];
            HashPages(level, parent);
            tree = [..parent, ..tree];
            level = parent;
        }

        return (tree, SHA256.HashData(tree.AsSpan(0, PageSize)));
    }

    private static void HashPages(ReadOnlySpan<byte> data, Span<byte> output)
    {
        Span<byte> lastPage = stackalloc byte[PageSize];
        for (; data.Length > 0; output = output[SHA256.HashSizeInBytes..])
        {
            if (data.Length >= PageSize)
            {
                SHA256.HashData(data[..PageSize], output);
                data = data[PageSize..];
            }
            else
            {
                lastPage.Clear();
                data.CopyTo(lastPage);
                SHA256.HashData(lastPage, output);
                data = [];
            }
        }
    }

    private static int HashedSize(long dataLength)
    {
        var hashes = (dataLength + PageSize - 1) / PageSize * SHA256.HashSizeInBytes;
        return checked((int)((hashes + PageSize - 1) / PageSize * PageSize));
    }

    private delegate void ChunkHandler(int index, ReadOnlySpan<byte> chunk);

    private static void ForEachChunk(SafeFileHandle file, long length, CancellationToken cancellationToken, ChunkHandler handler)
    {
        var options = new ParallelOptions
        {
            CancellationToken = cancellationToken,
            MaxDegreeOfParallelism = int.Min(8, Environment.ProcessorCount)
        };
        Parallel.For(0, ChunkCount(length), options, () => new byte[ChunkSize], (index, _, buffer) =>
        {
            var offset = (long)index * ChunkSize;
            var chunk = buffer.AsSpan(0, (int)long.Min(ChunkSize, length - offset));
            for (var read = 0; read < chunk.Length;)
            {
                var count = RandomAccess.Read(file, chunk[read..], offset + read);
                read += count > 0 ? count : throw new EndOfStreamException();
            }

            handler(index, chunk);
            return buffer;
        }, _ => { });
    }

    private static int ChunkCount(long length) => checked((int)((length + ChunkSize - 1) / ChunkSize));

    private static int HashSize(HashAlgorithmName hashAlgorithm) =>
        hashAlgorithm == HashAlgorithmName.SHA512 ? SHA512.HashSizeInBytes : SHA256.HashSizeInBytes;
}
