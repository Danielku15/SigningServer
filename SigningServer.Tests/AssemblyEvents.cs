using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using NLog;
using NLog.Extensions.Logging;
using NLog.Web;
using NUnit.Framework;
using SigningServer.Testing;

namespace SigningServer.Test;

[SetUpFixture]
public class AssemblyEvents
{
    internal static Lazy<ValueTask<X509Certificate2>> Certificate = null!;
    internal static Lazy<ValueTask<AsymmetricAlgorithm>> PrivateKey = null!;
    private static ILogger<AssemblyEvents> _log = null!;

    /// <summary>
    /// A timestamp server for all tests, so that they do not depend on public ones.
    /// </summary>
    internal static LocalTimestampServer TimestampServer { get; private set; } = null!;

    internal static ILoggerFactory LoggerProvider { get; private set; } = null!;

    [OneTimeSetUp]
    public void AssemblyInit()
    {
        LogManager.Setup().LoadConfigurationFromAppSettings();
        LogManager.ReconfigExistingLoggers();

        LoggerProvider = new NLogLoggerFactory(new NLogLoggerProvider(new NLogProviderOptions()));
        _log = LoggerProvider.CreateLogger<AssemblyEvents>();

        TimestampServer = new LocalTimestampServer(new TimestampAuthority(CreateTimestampingCertificate()));

        var certificatePath = Path.Combine(UnitTestBase.ExecutionDirectory, "Certificates",
            "SigningServer.Test.pfx");
        var certificatePassword = "SigningServer";

        _log.LogInformation("Loading certificate");

        var cert = X509CertificateLoader.LoadPkcs12FromFile(certificatePath, certificatePassword,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.DefaultKeySet | X509KeyStorageFlags.PersistKeySet);
        Certificate = new Lazy<ValueTask<X509Certificate2>>(ValueTask.FromResult(cert));
        PrivateKey = new Lazy<ValueTask<AsymmetricAlgorithm>>(ValueTask.FromResult(cert.GetECDsaPrivateKey() ??
                                                              cert.GetRSAPrivateKey() ??
                                                              (AsymmetricAlgorithm)cert.GetDSAPrivateKey()!));
        _log.LogInformation("Certificate loaded");
    }


    private static X509Certificate2 CreateTimestampingCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=SigningServer Test Timestamps", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.8")], true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    [OneTimeTearDown]
    public async Task AssemblyCleanup()
    {
        TimestampServer.Dispose();
        try
        {
            _log.LogInformation("Removeing test certificate from store");
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            store.Remove(await Certificate.Value);
            store.Close();
            _log.LogInformation("Certificate removed");
        }
        catch (Exception e)
        {
            _log.LogError(e, "Failed to cleanup certificate from store");
        }
    }
}
