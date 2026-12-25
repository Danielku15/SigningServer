using System.Collections.Generic;
using System.Linq;

namespace SigningServer.Android.Apk;

/// <summary>
/// Defines which certificate is used on which Android versions.
/// </summary>
/// <remarks>
/// Android before API level 28 (v1 and v2 signatures) can't handle rotations and always needs the oldest certificate.
/// A rotation for API level 33 and newer is stored separately as v3.1, as older versions have problems with it.
/// </remarks>
internal sealed record ApkSigningPlan
{
    private const int MinSdkVersionV3 = 28;
    private const int MinSdkVersionV31 = 33;

    // The API level which introduced the signature algorithms. Tools display it, but it has no effect on devices.
    private const int MinSdkVersionAlgorithms = 24;

    /// <summary>The signer of the v1 and v2 signature.</summary>
    public required ApkSignerKey Oldest { get; init; }

    /// <summary>The signer of the v3 signature.</summary>
    public required ApkVersionedSigner V3 { get; init; }

    /// <summary>The signer of the v3.1 signature.</summary>
    public ApkVersionedSigner? V31 { get; init; }

    public static ApkSigningPlan Create(ApkSignerKey signer) => new()
    {
        Oldest = signer,
        V3 = new ApkVersionedSigner(signer, MinSdkVersionAlgorithms, int.MaxValue, null)
    };

    /// <summary>
    /// Creates a plan for a rotated certificate.
    /// </summary>
    /// <param name="signer">The current signer.</param>
    /// <param name="previousSigners">The previous signers starting with the oldest one.</param>
    /// <param name="lineage">The existing history of the certificates, or null to create it.</param>
    /// <param name="rotationMinSdkVersion">The lowest API level which uses the current signer.</param>
    /// <param name="minSdkVersion">The lowest API level supported by the app.</param>
    public static ApkSigningPlan Create(ApkSignerKey signer, IReadOnlyList<ApkSignerKey> previousSigners,
        SigningCertificateLineage? lineage, int rotationMinSdkVersion, int minSdkVersion)
    {
        var oldest = previousSigners[0];
        lineage = lineage == null
            ? SigningCertificateLineage.Create(previousSigners.Append(signer).ToList())
            : lineage.Select(oldest.Certificate, signer.Certificate);
        if (rotationMinSdkVersion < MinSdkVersionV31)
        {
            rotationMinSdkVersion = MinSdkVersionV3;
        }

        var current = new ApkVersionedSigner(signer, rotationMinSdkVersion, int.MaxValue, lineage);
        return rotationMinSdkVersion <= int.Max(MinSdkVersionV3, minSdkVersion)
            ? new ApkSigningPlan { Oldest = oldest, V3 = current }
            : new ApkSigningPlan
            {
                Oldest = oldest,
                V3 = new ApkVersionedSigner(oldest, MinSdkVersionAlgorithms, rotationMinSdkVersion - 1, null),
                V31 = current
            };
    }
}

/// <summary>
/// A signer which is used for a range of Android versions.
/// </summary>
internal sealed record ApkVersionedSigner(ApkSignerKey Key, int MinSdkVersion, int MaxSdkVersion, SigningCertificateLineage? Lineage);
