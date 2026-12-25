using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SigningServer.Core;

namespace SigningServer.Signing.Configuration;

/// <summary>
/// Represents the settings to sign updates of Android apps which were signed with other certificates before.
/// </summary>
/// <remarks>
/// The certificate this belongs to usually signs all kinds of files. The previous certificates are therefore only used
/// for APKs, and problems with them don't affect other files.
/// </remarks>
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

    private readonly SemaphoreSlim _loadLock = new(1);
    private ILogger _logger = NullLogger.Instance;
    private IHardwareCertificateUnlocker? _unlocker;

    // Only set for clones, which are used by one signing operation at a time.
    private Func<Task<CertificateConfiguration[]>>? _clonePreviousCertificates;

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
        var previousCertificates = new Lazy<Task<CertificateConfiguration[]>>(async () =>
            await (await useCertificate()).AndroidRotation!.UsePreviousCertificatesAsync());
        var previousSigners = Enumerable.Range(0, PreviousCertificates.Length)
            .Select(i => new SigningIdentity(
                new Lazy<ValueTask<X509Certificate2>>(async () => (await previousCertificates.Value)[i].Certificate!),
                new Lazy<ValueTask<AsymmetricAlgorithm>>(async () => (await previousCertificates.Value)[i].PrivateKey!)
            ))
            .ToArray();

        return new AndroidSigningRotation(previousSigners)
        {
            LineageFile = string.IsNullOrEmpty(LineageFile) ? null : LineageFile, MinSdkVersion = MinSdkVersion
        };
    }

    /// <summary>
    /// Loads the previous certificates to report problems early. Problems are logged and loading is tried again
    /// when the certificates are needed.
    /// </summary>
    internal async Task TryLoadAsync(ILogger logger, IHardwareCertificateUnlocker? unlocker)
    {
        _logger = logger;
        _unlocker = unlocker;
        try
        {
            await UsePreviousCertificatesAsync();
        }
        catch (Exception e)
        {
            logger.LogError(e, "APKs cannot be signed, other files are not affected: {message}", e.Message);
        }
    }

    /// <summary>
    /// Creates an independent instance which loads its own previous certificates when they are needed.
    /// </summary>
    internal AndroidRotationConfiguration CloneForSigning(ILogger<CertificateConfiguration> logger,
        IHardwareCertificateUnlocker unlocker)
    {
        return new AndroidRotationConfiguration
        {
            LineageFile = LineageFile,
            MinSdkVersion = MinSdkVersion,
            _clonePreviousCertificates = async () =>
            {
                Validate();
                return await ClonePreviousCertificatesAsync(logger, unlocker);
            }
        };
    }

    private async Task<CertificateConfiguration[]> UsePreviousCertificatesAsync()
    {
        await _loadLock.WaitAsync();
        try
        {
            if (_clonePreviousCertificates == null)
            {
                Validate();
                await LoadPreviousCertificatesAsync();
            }
            else if (!HasWorkingPreviousCertificates())
            {
                DisposePreviousCertificates();
                PreviousCertificates = await _clonePreviousCertificates();
            }

            return PreviousCertificates;
        }
        finally
        {
            _loadLock.Release();
        }
    }

    private async Task LoadPreviousCertificatesAsync()
    {
        foreach (var previous in PreviousCertificates.Where(c => c.Certificate == null))
        {
            try
            {
                _logger.LogInformation("Loading previous Android certificate '{previous}'", previous);
                await previous.LoadCertificateAsync(_logger, _unlocker);
            }
            catch (Exception e)
            {
                throw CreateLoadException(previous, e);
            }
        }
    }

    private async Task<CertificateConfiguration[]> ClonePreviousCertificatesAsync(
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

        return clones.ToArray();
    }

    private bool HasWorkingPreviousCertificates()
    {
        try
        {
            foreach (var previous in PreviousCertificates)
            {
                previous.VerifyPrivateKey();
            }

            return PreviousCertificates.Length > 0;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    internal void DisposePreviousCertificates()
    {
        foreach (var previous in PreviousCertificates)
        {
            previous.DisposeCertificate();
        }

        PreviousCertificates = Array.Empty<CertificateConfiguration>();
    }

    private static InvalidConfigurationException CreateLoadException(CertificateConfiguration previous, Exception e)
    {
        return new InvalidConfigurationException(
            $"Could not load the previous Android certificate '{previous}': {e.Message}", e);
    }
}
