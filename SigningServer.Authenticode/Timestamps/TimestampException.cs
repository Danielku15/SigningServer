using System;
using System.IO;

namespace SigningServer.Authenticode.Timestamps;

/// <summary>
/// A timestamp server did not provide a valid timestamp.
/// </summary>
public sealed class TimestampException(string message, Exception? innerException = null)
    : IOException(message, innerException)
{
    /// <summary>
    /// Whether another attempt can be successful.
    /// </summary>
    public bool IsTransient { get; init; }
}
