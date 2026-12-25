using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace SigningServer.Core;

/// <summary>
/// A certificate together with its private key.
/// </summary>
/// <param name="Certificate">The certificate used during the signing operation.</param>
/// <param name="PrivateKey">The private key belonging to the <see cref="Certificate"/>.</param>
public record SigningIdentity(
    Lazy<ValueTask<X509Certificate2>> Certificate,
    Lazy<ValueTask<AsymmetricAlgorithm>> PrivateKey
);

/// <summary>
/// Describes how an Android app moves from previous signing certificates to the current one.
/// Android only accepts updates of an app with a different certificate if the previous certificate approved it.
/// </summary>
/// <param name="PreviousSigners">
/// The certificates used before the current one, starting with the oldest. The oldest one signs for all devices
/// which do not support the rotation. All of them are needed unless a <see cref="LineageFile"/> is provided,
/// in which case only the oldest one is required.
/// </param>
public record AndroidSigningRotation(IReadOnlyList<SigningIdentity> PreviousSigners)
{
    /// <summary>
    /// The first Android version (API level) on which the rotation is supported reliably.
    /// </summary>
    public const int DefaultMinSdkVersion = 33;

    /// <summary>
    /// The path to a signing certificate lineage created with <c>apksigner rotate</c>.
    /// If not set, the lineage is created from the <see cref="PreviousSigners"/>.
    /// </summary>
    public string? LineageFile { get; init; }

    /// <summary>
    /// The lowest API level on which the current certificate is used. Values below 33 are treated as 28, as APKs
    /// can't contain a rotation for the versions in between.
    /// </summary>
    public int MinSdkVersion { get; init; } = DefaultMinSdkVersion;
}
