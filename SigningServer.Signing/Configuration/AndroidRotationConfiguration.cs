using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using SigningServer.Core;

namespace SigningServer.Signing.Configuration;

/// <summary>
/// Represents the settings to sign updates of Android apps which were signed with other certificates before.
/// </summary>
public class AndroidRotationConfiguration
{
    /// <summary>
    /// Android 9, the first version supporting the rotation of certificates.
    /// </summary>
    private const int LowestMinSdkVersion = 28;

    /// <summary>
    /// The certificates used before the current one, starting with the oldest.
    /// They are not available to clients, any credentials configured on them are ignored.
    /// </summary>
    public CertificateConfiguration[] PreviousCertificates { get; set; } = Array.Empty<CertificateConfiguration>();

    /// <summary>
    /// The path to a signing certificate lineage created with <c>apksigner rotate</c>.
    /// If not set, the lineage is created from the <see cref="PreviousCertificates"/>.
    /// </summary>
    public string? LineageFile { get; set; }

    /// <summary>
    /// The lowest Android version (API level) on which the current certificate is used.
    /// Only 28 or values from 33 on are possible.
    /// </summary>
    public int MinSdkVersion { get; set; } = AndroidSigningRotation.DefaultMinSdkVersion;

    internal bool IsLoaded =>
        PreviousCertificates is { Length: > 0 } && PreviousCertificates.All(c => c.Certificate != null);

    /// <exception cref="InvalidConfigurationException">Thrown if the settings are incomplete or contradicting.</exception>
    public void Validate()
    {
        if (PreviousCertificates is not { Length: > 0 })
        {
            throw new InvalidConfigurationException(
                $"AndroidRotation needs at least one certificate in {nameof(PreviousCertificates)}, remove AndroidRotation if the certificate was never changed");
        }

        var nested = PreviousCertificates.FirstOrDefault(c => c.AndroidRotation != null);
        if (nested != null)
        {
            throw new InvalidConfigurationException(
                $"The previous certificate '{nested}' has its own AndroidRotation, list all previous certificates in the {nameof(PreviousCertificates)} of the current certificate instead (oldest first)");
        }

        if (MinSdkVersion != LowestMinSdkVersion && MinSdkVersion < AndroidSigningRotation.DefaultMinSdkVersion)
        {
            throw new InvalidConfigurationException(
                $"The {nameof(MinSdkVersion)} of AndroidRotation is {MinSdkVersion} but APKs can only contain a rotation for API level {LowestMinSdkVersion} or for {AndroidSigningRotation.DefaultMinSdkVersion} and higher");
        }

        if (!string.IsNullOrEmpty(LineageFile) && !File.Exists(LineageFile))
        {
            throw new InvalidConfigurationException(
                $"The {nameof(LineageFile)} of AndroidRotation does not exist: '{Path.GetFullPath(LineageFile)}'");
        }
    }

    /// <summary>
    /// Creates the description of the rotation for signing requests.
    /// </summary>
    /// <param name="useCertificate">
    /// Provides the loaded certificate this rotation (or the one it was cloned from) belongs to.
    /// Only called when a previous certificate or its private key is accessed.
    /// </param>
    public AndroidSigningRotation ToSigningRotation(Func<ValueTask<CertificateConfiguration>> useCertificate)
    {
        var previousSigners = Enumerable.Range(0, PreviousCertificates.Length)
            .Select(i => new SigningIdentity(
                new Lazy<ValueTask<X509Certificate2>>(async () => (await UsePreviousAsync(i)).Certificate!),
                new Lazy<ValueTask<AsymmetricAlgorithm>>(async () => (await UsePreviousAsync(i)).PrivateKey!)
            ))
            .ToArray();

        return new AndroidSigningRotation(previousSigners)
        {
            LineageFile = string.IsNullOrEmpty(LineageFile) ? null : LineageFile, MinSdkVersion = MinSdkVersion
        };

        async ValueTask<CertificateConfiguration> UsePreviousAsync(int index) =>
            (await useCertificate()).AndroidRotation!.PreviousCertificates[index];
    }

    internal async Task LoadCertificatesAsync(ILogger logger, IHardwareCertificateUnlocker? unlocker)
    {
        foreach (var previous in PreviousCertificates)
        {
            try
            {
                logger.LogInformation("Loading previous Android certificate '{previous}'", previous);
                await previous.LoadCertificateAsync(logger, unlocker);
            }
            catch (Exception e)
            {
                throw CreateLoadException(previous, e);
            }
        }
    }

    internal async ValueTask<AndroidRotationConfiguration> CloneForSigningAsync(
        ILogger<CertificateConfiguration> logger, IHardwareCertificateUnlocker unlocker)
    {
        var clones = new List<CertificateConfiguration>();
        foreach (var previous in PreviousCertificates)
        {
            try
            {
                clones.Add(await previous.CloneForSigningAsync(logger, unlocker));
            }
            catch (Exception e)
            {
                clones.ForEach(c => c.DisposeCertificate());
                throw CreateLoadException(previous, e);
            }
        }

        return new AndroidRotationConfiguration
        {
            PreviousCertificates = clones.ToArray(), LineageFile = LineageFile, MinSdkVersion = MinSdkVersion
        };
    }

    private static InvalidConfigurationException CreateLoadException(CertificateConfiguration previous, Exception e)
    {
        return new InvalidConfigurationException(
            $"Could not load the previous Android certificate '{previous}': {e.Message}", e);
    }
}
