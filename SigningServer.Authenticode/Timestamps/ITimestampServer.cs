using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace SigningServer.Authenticode.Timestamps;

/// <summary>
/// Confirms the time at which a signature existed.
/// </summary>
public interface ITimestampServer
{
    /// <summary>
    /// Requests a timestamp.
    /// </summary>
    /// <param name="signature">The signature value to timestamp.</param>
    /// <param name="hashAlgorithm">The hash algorithm to use if the protocol leaves the choice to the client.</param>
    /// <param name="cancellationToken">A token to support cancellation.</param>
    Task<Timestamp> TimestampAsync(byte[] signature, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken);
}
