namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// The place of the signature or the catalog of an encrypted package.
/// </summary>
/// <param name="Offset">The position in the file, also for packages in a bundle. 0 if the part does not exist.</param>
/// <param name="IsCompressed">Whether the part is stored as deflate stream.</param>
/// <param name="Length">The length of the content.</param>
/// <param name="StoredLength">The length in the file.</param>
internal readonly record struct EncryptedPart(long Offset, bool IsCompressed, uint Length, uint StoredLength)
{
    public bool Exists => Offset != 0;
    public long End => Offset + StoredLength;
}
