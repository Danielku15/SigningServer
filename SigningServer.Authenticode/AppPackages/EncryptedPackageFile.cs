namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// A file in an encrypted package.
/// </summary>
/// <param name="Id">The number by which the block map refers to the file.</param>
/// <param name="IsEncrypted">Whether the file is encrypted. The manifest and the block map never are.</param>
/// <param name="IsCompressed">Whether the file is stored as deflate stream.</param>
/// <param name="Offset">The position relative to the start of the package.</param>
/// <param name="Length">The length of the content.</param>
/// <param name="StoredLength">The length in the package without padding.</param>
internal sealed record EncryptedPackageFile(long Id, bool IsEncrypted, bool IsCompressed, long Offset, long Length, long StoredLength)
{
    private const int EncryptionBlockSize = 512;

    /// <summary>
    /// The length in the package. Encrypted files are padded to complete blocks.
    /// </summary>
    public long PaddedLength => IsEncrypted
        ? (StoredLength + EncryptionBlockSize - 1) / EncryptionBlockSize * EncryptionBlockSize
        : StoredLength;
}
