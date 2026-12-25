using System.IO;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Formats;

/// <summary>
/// A file format which can hold an Authenticode signature. All files have to be readable, writable and seekable.
/// </summary>
/// <remarks>
/// All methods throw an <see cref="InvalidDataException"/> if the file does not have this format or is damaged.
/// </remarks>
public interface IAuthenticodeFormat
{
    /// <summary>
    /// Checks whether the file has a signature for its current content. The certificate of the signature is not checked.
    /// </summary>
    bool IsSigned(Stream file);

    /// <summary>
    /// Signs the file and replaces an existing signature. The file is not changed before the new signature is complete.
    /// </summary>
    Task SignAsync(Stream file, AuthenticodeSigner signer, CancellationToken cancellationToken);

    /// <summary>
    /// Removes the signature, if there is one.
    /// </summary>
    void RemoveSignature(Stream file);
}
