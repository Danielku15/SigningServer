namespace SigningServer.Authenticode.Formats;

internal static class Alignment
{
    /// <summary>
    /// Gets the number of bytes which are missing to the next multiple of the alignment, a power of two.
    /// </summary>
    public static int GetPadding(long length, int alignment) => (int)(-length & (alignment - 1));
}
