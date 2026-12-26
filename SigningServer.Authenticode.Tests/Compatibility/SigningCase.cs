using System;
using System.Security.Cryptography;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// The known and wanted differences to Windows.
/// </summary>
internal enum Deviation
{
    None,

    /// <summary>Windows signs the file, SigningServer refuses it.</summary>
    ManagedRefuses,

    /// <summary>Windows refuses the file, SigningServer signs it.</summary>
    WindowsRefuses,

    /// <summary>Both sign the file with another result.</summary>
    OtherResult
}

/// <summary>
/// A file which is signed by Windows and by SigningServer.
/// </summary>
/// <param name="Name">The unique name, which is also used in the baseline.</param>
/// <param name="Extension">The extension without dot, which selects the format.</param>
/// <param name="Create">Creates the content, which has to be the same on all systems.</param>
internal sealed record SigningCase(string Name, string Extension, Func<byte[]> Create)
{
    public HashAlgorithmName HashAlgorithm { get; init; } = HashAlgorithmName.SHA256;
    public CompatibilityCertificate Certificate { get; init; } = CompatibilityCertificate.Rsa;
    public bool HasTimestamp { get; init; }
    public Deviation Deviation { get; init; }

    /// <summary>The reason of the deviation.</summary>
    public string? Reason { get; init; }

    public override string ToString() => Name;
}
