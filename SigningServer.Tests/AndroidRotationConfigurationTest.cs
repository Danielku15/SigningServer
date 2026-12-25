using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using NUnit.Framework;
using SigningServer.ClientCore;
using SigningServer.ClientCore.Configuration;
using SigningServer.Core;
using SigningServer.Dtos;
using SigningServer.Server;
using SigningServer.Server.Configuration;
using SigningServer.Server.Controllers;
using SigningServer.Server.Util;
using SigningServer.Signing;
using SigningServer.Signing.Configuration;
using SigningServer.StandaloneClient;
using SignFileRequestDto = SigningServer.Server.Dtos.SignFileRequestDto;

namespace SigningServer.Test;

public class AndroidRotationConfigurationTest
{
    private const string RotationJson =
        """
        "AndroidRotation": {
          "PreviousCertificates": [
            { "CertificateName": "2019", "LocalStore": { "StoreName": "My", "Thumbprint": "aa", "TokenPin": "1234" } },
            { "CertificateName": "2023", "Azure": { "KeyVaultUrl": "https://vault", "CertificateName": "old" } },
            { "CertificateName": "2025", "SigningServer": { "SigningServer": "https://signing", "Username": "old" } }
          ],
          "LineageFile": "lineage.bin",
          "MinSdkVersion": 28
        }
        """;

    private string _lineageFile = null!;

    [SetUp]
    public void SetUp()
    {
        _lineageFile = Path.GetTempFileName();
    }

    [TearDown]
    public void TearDown()
    {
        File.Delete(_lineageFile);
    }

    [Test]
    public void Parse_ServerConfiguration()
    {
        var configuration = ParseServerConfiguration($$"""{ "Certificates": [ { {{RotationJson}} } ] }""");

        AssertParsedRotation(configuration.Certificates.Single().AndroidRotation);
    }

    [Test]
    public async Task Parse_StandaloneClientConfiguration()
    {
        await File.WriteAllTextAsync(_lineageFile, $$"""{ "Server": { {{RotationJson}} } }""");
        string[] args = ["--config", _lineageFile];
        using var host = Host.CreateDefaultBuilder().UseSigningClientConfiguration(args).Build();
        var loader = new StandaloneSigningConfigurationLoader(
            host.Services.GetRequiredService<IConfiguration>(),
            new NullLogger<DefaultSigningConfigurationLoader<StandaloneSigningClientConfiguration>>(),
            args);

        var configuration = await loader.LoadConfigurationAsync();

        AssertParsedRotation(configuration!.Server.AndroidRotation);
    }

    private static void AssertParsedRotation(AndroidRotationConfiguration? rotation)
    {
        rotation.Should().NotBeNull();
        rotation!.LineageFile.Should().Be("lineage.bin");
        rotation.MinSdkVersion.Should().Be(28);
        rotation.PreviousCertificates.Select(c => c.CertificateName).Should().Equal("2019", "2023", "2025");
        rotation.PreviousCertificates[0].LocalStore!.TokenPin.Should().Be("1234");
        rotation.PreviousCertificates[1].Azure!.CertificateName.Should().Be("old");
        rotation.PreviousCertificates[2].SigningServer!.Username.Should().Be("old");
    }

    [Test]
    public void Parse_Defaults()
    {
        var configuration = ParseServerConfiguration(
            """{ "Certificates": [ { }, { "CertificateName": "a", "AndroidRotation": { "PreviousCertificates": [ { "CertificateName": "b" } ] } } ] }""");

        configuration.Certificates.First().AndroidRotation.Should().BeNull();
        var rotation = configuration.Certificates.Last().AndroidRotation!;
        rotation.LineageFile.Should().BeNull();
        rotation.MinSdkVersion.Should().Be(AndroidSigningRotation.DefaultMinSdkVersion);
        rotation.Invoking(r => r.Validate()).Should().NotThrow();
    }

    [Test]
    public void Validate_EmptyPreviousCertificates_Fails()
    {
        AssertInvalid(new AndroidRotationConfiguration(), "*at least one certificate*");
    }

    [Test]
    public void Validate_NestedRotation_Fails()
    {
        using var previous = new RemoteCertificate("previous");
        previous.Configuration.AndroidRotation = new AndroidRotationConfiguration();

        AssertInvalid(CreateRotation(previous), "*'Name: previous*has its own AndroidRotation*");
    }

    [TestCase(27, false)]
    [TestCase(28, true)]
    [TestCase(29, false)]
    [TestCase(32, false)]
    [TestCase(33, true)]
    public void Validate_ChecksMinSdkVersion(int minSdkVersion, bool isValid)
    {
        using var previous = new RemoteCertificate("previous");
        var rotation = CreateRotation(previous);
        rotation.MinSdkVersion = minSdkVersion;

        if (isValid)
        {
            rotation.Validate();
        }
        else
        {
            AssertInvalid(rotation, $"*MinSdkVersion*{minSdkVersion}*28*33*");
        }
    }

    [Test]
    public void Validate_ChecksLineageFile()
    {
        using var previous = new RemoteCertificate("previous");
        var rotation = CreateRotation(previous);

        rotation.LineageFile = _lineageFile + ".missing";
        AssertInvalid(rotation, "*LineageFile*does not exist*.missing*");

        rotation.LineageFile = _lineageFile;
        rotation.Validate();
    }

    [Test]
    public async Task Load_LoadsPreviousCertificatesOnce()
    {
        using var remote = new RemoteCertificate("current");
        using var oldest = new RemoteCertificate("oldest");
        using var previous = new RemoteCertificate("previous");
        remote.Configuration.AndroidRotation = CreateRotation(oldest, previous);

        await remote.Configuration.LoadCertificateAsync(NullLogger.Instance, null);
        await remote.Configuration.LoadCertificateAsync(NullLogger.Instance, null);

        new[] { remote, oldest, previous }.Should().OnlyContain(r => r.LoadCount == 1);
        remote.Configuration.Certificate!.Subject.Should().Be("CN=current");
        oldest.Configuration.Certificate!.Subject.Should().Be("CN=oldest");
        previous.Configuration.Certificate!.Subject.Should().Be("CN=previous");
        previous.Configuration.PrivateKey.Should().NotBeNull();
    }

    [TestCase(true)]
    [TestCase(false)]
    public async Task UnavailablePreviousCertificate_OnlyAffectsApks(bool pooling)
    {
        using var remote = new RemoteCertificate("current");
        using var previous = new RemoteCertificate("previous") { IsAvailable = false };
        remote.Configuration.AndroidRotation = CreateRotation(previous);
        var logger = new Mock<ILogger>();
        await remote.Configuration.LoadCertificateAsync(logger.Object, null);
        logger.Invocations.Should().Contain(i => LogLevel.Error.Equals(i.Arguments[0]));
        var configuration = CreateServerConfiguration(remote);
        var provider = pooling ? CreatePooledProvider(configuration) : new NonPooledCertificateProvider(configuration);

        await SignWithControllerAsync(configuration, provider, async request =>
        {
            (await request.Certificate.Value).Subject.Should().Be("CN=current");
            (await request.PrivateKey.Value).Should().NotBeNull();
        });
        await SignWithControllerAsync(configuration, provider, request =>
            request.AndroidRotation!.PreviousSigners.Single().Awaiting(s => s.Certificate.Value.AsTask()).Should()
                .ThrowAsync<InvalidConfigurationException>().WithMessage("*previous Android certificate 'Name: previous*Permission Denied*"));

        previous.IsAvailable = true;
        await SignWithControllerAsync(configuration, provider, async request =>
            (await request.AndroidRotation!.PreviousSigners.Single().Certificate.Value).Subject.Should().Be("CN=previous"));
    }

    [Test]
    public async Task PreviousCertificates_AreNotUsedForOtherFiles()
    {
        using var remote = new RemoteCertificate("current");
        using var previous = new RemoteCertificate("previous");
        remote.Configuration.AndroidRotation = CreateRotation(previous);
        await remote.Configuration.LoadCertificateAsync(NullLogger.Instance, null);
        var configuration = CreateServerConfiguration(remote);
        var provider = CreatePooledProvider(configuration);

        for (var i = 0; i < 3; i++)
        {
            await SignWithControllerAsync(configuration, provider, async request => await request.PrivateKey.Value);
        }

        remote.SignatureCount.Should().Be(3);
        previous.LoadCount.Should().Be(1, "it is only loaded at startup");
        previous.SignatureCount.Should().Be(0);
    }

    [Test]
    public async Task Clone_FailingPreviousCertificate_ReleasesLoadedCertificates()
    {
        using var remote = new RemoteCertificate("current");
        using var oldest = new RemoteCertificate("oldest");
        using var previous = new RemoteCertificate("previous");
        remote.Configuration.AndroidRotation = CreateRotation(oldest, previous);
        await remote.Configuration.LoadCertificateAsync(NullLogger.Instance, null);
        previous.IsAvailable = false;
        var clone = await remote.Configuration.CloneForSigningAsync(new NullLogger<CertificateConfiguration>(),
            Mock.Of<IHardwareCertificateUnlocker>());

        await FluentActions.Awaiting(() => UsePreviousAsync(remote, clone, 0)).Should().ThrowAsync<InvalidConfigurationException>();

        oldest.DisposedKeys.Should().Be(1);
        remote.DisposedKeys.Should().Be(0);
    }

    [TestCase(true)]
    [TestCase(false)]
    public async Task Controller_PassesRotationToSigningTool(bool pooling)
    {
        using var remote = new RemoteCertificate("current");
        using var oldest = new RemoteCertificate("oldest");
        using var previous = new RemoteCertificate("previous");
        remote.Configuration.AndroidRotation = CreateRotation(oldest, previous);
        await remote.Configuration.LoadCertificateAsync(NullLogger.Instance, null);
        var configuration = CreateServerConfiguration(remote);
        var provider = pooling ? CreatePooledProvider(configuration) : new NonPooledCertificateProvider(configuration);

        await SignWithControllerAsync(configuration, provider, async request =>
        {
            remote.LoadCount.Should().Be(1, "certificates should only be taken from the pool when needed");
            await AssertRotationAsync(request);
        });

        remote.LoadCount.Should().Be(pooling ? 2 : 1);
        previous.LoadCount.Should().Be(pooling ? 2 : 1);
    }

    [Test]
    public async Task Controller_WithoutRotation_PassesNone()
    {
        using var remote = new RemoteCertificate("current");
        await remote.Configuration.LoadCertificateAsync(NullLogger.Instance, null);
        var configuration = CreateServerConfiguration(remote);

        await SignWithControllerAsync(configuration, CreatePooledProvider(configuration), request =>
        {
            request.AndroidRotation.Should().BeNull();
            return Task.CompletedTask;
        });
    }

    [Test]
    public async Task StandaloneClient_PassesRotationToSigningTool()
    {
        using var remote = new RemoteCertificate("current");
        using var oldest = new RemoteCertificate("oldest");
        using var previous = new RemoteCertificate("previous");
        remote.Configuration.AndroidRotation = CreateRotation(oldest, previous);
        var signingTool = new CallbackSigningTool(AssertRotationAsync);
        using var client = new StandaloneSigningClient(
            new StandaloneSigningClientConfiguration { Server = remote.Configuration, Sources = [_lineageFile], Retry = 0 },
            new NullLogger<StandaloneSigningClient>(),
            new ManagedHashSigningTool(),
            new EnumerableSigningToolProvider([signingTool]));

        await client.InitializeAsync();
        await client.SignFilesAsync();

        signingTool.CallCount.Should().Be(1);
    }

    [Test]
    public async Task Provider_PreviousCertificatesCannotBeSelected()
    {
        using var remote = new RemoteCertificate("current");
        using var previous = new RemoteCertificate("previous");
        remote.Configuration.Credentials = [new CertificateAccessCredentials { Username = "new", Password = "new" }];
        previous.Configuration.Credentials = [new CertificateAccessCredentials { Username = "old", Password = "old" }];
        remote.Configuration.AndroidRotation = CreateRotation(previous);
        await remote.Configuration.LoadCertificateAsync(NullLogger.Instance, null);
        var configuration = CreateServerConfiguration(remote);

        foreach (var provider in new ICertificateProvider[]
                 {
                     new NonPooledCertificateProvider(configuration), CreatePooledProvider(configuration)
                 })
        {
            provider.Get("new", "new").Should().NotBeNull();
            provider.Get("old", "old").Should().BeNull();
            provider.Get(null, null).Should().BeNull();
        }
    }

    [Test]
    public async Task PooledProvider_DestroysPreviousCertificates()
    {
        using var remote = new RemoteCertificate("current");
        using var previous = new RemoteCertificate("previous");
        remote.Configuration.AndroidRotation = CreateRotation(previous);
        await remote.Configuration.LoadCertificateAsync(NullLogger.Instance, null);
        var provider = CreatePooledProvider(CreateServerConfiguration(remote));
        var accessor = provider.Get(null, null)!;
        var used = await UsePreviousAsync(remote, await accessor.UseCertificate(), 0);

        await provider.DestroyAsync(accessor);

        used.Handle.Should().Be(IntPtr.Zero);
        previous.DisposedKeys.Should().Be(1);
        previous.Configuration.Certificate!.Handle.Should().NotBe(IntPtr.Zero);
    }

    [Test]
    public async Task PooledProvider_ReplacesBrokenPreviousCertificate()
    {
        using var remote = new RemoteCertificate("current");
        using var previous = new RemoteCertificate("previous");
        remote.Configuration.AndroidRotation = CreateRotation(previous);
        await remote.Configuration.LoadCertificateAsync(NullLogger.Instance, null);
        var provider = CreatePooledProvider(CreateServerConfiguration(remote));
        var accessor = provider.Get(null, null)!;
        var broken = await UsePreviousAsync(remote, await accessor.UseCertificate(), 0);
        await provider.ReturnAsync(null, accessor);
        previous.FailingSignatures = 1;

        var replacement = await UsePreviousAsync(remote, await provider.Get(null, null)!.UseCertificate(), 0);

        replacement.Should().NotBeSameAs(broken);
        previous.FailingSignatures.Should().Be(0);
        previous.LoadCount.Should().Be(3);
    }

    private static async Task<X509Certificate2> UsePreviousAsync(RemoteCertificate baseCertificate,
        CertificateConfiguration used, int index) =>
        await baseCertificate.Configuration.AndroidRotation!.ToSigningRotation(() => ValueTask.FromResult(used))
            .PreviousSigners[index].Certificate.Value;

    private static SigningServerConfiguration ParseServerConfiguration(string json)
    {
        var configuration = new SigningServerConfiguration();
        new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json)))
            .Build()
            .Bind(configuration);
        return configuration;
    }

    private static void AssertInvalid(AndroidRotationConfiguration rotation, string message)
    {
        rotation.Invoking(r => r.Validate()).Should().Throw<InvalidConfigurationException>().WithMessage(message);
    }

    private static AndroidRotationConfiguration CreateRotation(params RemoteCertificate[] previous)
    {
        return new AndroidRotationConfiguration { PreviousCertificates = previous.Select(p => p.Configuration).ToArray() };
    }

    private static SigningServerConfiguration CreateServerConfiguration(RemoteCertificate certificate)
    {
        return new SigningServerConfiguration
        {
            Certificates = [certificate.Configuration], WorkingDirectory = Path.GetTempPath()
        };
    }

    private static ICertificateProvider CreatePooledProvider(SigningServerConfiguration configuration)
    {
        var certificateLogger = new NullLogger<CertificateConfiguration>();
        return new PooledCertificateProvider(configuration, new NullLogger<PooledCertificateProvider>(),
            certificateLogger,
            new HardwareCertificateUnlocker(new NullLogger<HardwareCertificateUnlocker>(), certificateLogger,
                configuration));
    }

    private static async Task SignWithControllerAsync(SigningServerConfiguration configuration,
        ICertificateProvider provider, Func<SignFileRequest, Task> onSign)
    {
        var signingTool = new CallbackSigningTool(onSign);
        var controller = new SigningController(new NullLogger<SigningController>(),
            new EnumerableSigningToolProvider([signingTool]), null!, configuration, provider,
            new TestingSigningRequestTracker())
        {
            ControllerContext = new ControllerContext(new ActionContext(
                new DefaultHttpContext { Connection = { RemoteIpAddress = IPAddress.Loopback } }, new RouteData(),
                new ControllerActionDescriptor()))
        };

        var response = await controller.SignFileAsync(
            new SignFileRequestDto { FileToSign = new FormFile(new MemoryStream(new byte[1]), 0, 1, "FileToSign", "app.apk") },
            CancellationToken.None);

        response.ResponseDto.ErrorMessage.Should().BeNullOrEmpty();
        response.ResponseDto.Status.Should().Be(SignFileResponseStatus.FileSigned);
        signingTool.CallCount.Should().Be(1);
    }

    private static async Task AssertRotationAsync(SignFileRequest request)
    {
        var rotation = request.AndroidRotation!;
        rotation.MinSdkVersion.Should().Be(AndroidSigningRotation.DefaultMinSdkVersion);
        rotation.LineageFile.Should().BeNull();
        rotation.PreviousSigners.Should().HaveCount(2);

        var hash = SHA256.HashData("content"u8);
        foreach (var (signer, subject) in rotation.PreviousSigners
                     .Append(new SigningIdentity(request.Certificate, request.PrivateKey))
                     .Zip(["CN=oldest", "CN=previous", "CN=current"]))
        {
            var certificate = await signer.Certificate.Value;
            certificate.Subject.Should().Be(subject);
            var signature = ((ECDsa)await signer.PrivateKey.Value).SignHash(hash);
            certificate.GetECDsaPublicKey()!.VerifyHash(hash, signature).Should().BeTrue();
        }
    }

    private class CallbackSigningTool(Func<SignFileRequest, Task> onSign) : ISigningTool
    {
        public int CallCount { get; private set; }
        public string FormatName => "Test";
        public IReadOnlyList<string> SupportedFileExtensions => ["*"];
        public IReadOnlyList<string> SupportedHashAlgorithms => ["*"];

        public bool IsFileSupported(string fileName) => true;

        public ValueTask<bool> IsFileSignedAsync(string inputFileName, CancellationToken cancellationToken) =>
            ValueTask.FromResult(false);

        public async ValueTask<SignFileResponse> SignFileAsync(SignFileRequest signFileRequest,
            CancellationToken cancellationToken)
        {
            CallCount++;
            await onSign(signFileRequest);
            return new SignFileResponse(SignFileResponseStatus.FileSigned, string.Empty, []);
        }
    }

    /// <summary>
    /// A certificate available through a simulated signing server, usable on all platforms.
    /// </summary>
    private sealed class RemoteCertificate : HttpMessageHandler
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly X509Certificate2 _certificate;
        private readonly SharedHttpClient _client;

        public RemoteCertificate(string name)
        {
            _certificate = new CertificateRequest($"CN={name}", _key, HashAlgorithmName.SHA256)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            _client = new SharedHttpClient(this);
            Configuration = new CertificateConfiguration
            {
                CertificateName = name, SigningServer = new SigningServerApiConfiguration { HttpClient = _client }
            };
        }

        public CertificateConfiguration Configuration { get; }
        public bool IsAvailable { get; set; } = true;
        public int FailingSignatures { get; set; }
        public int LoadCount { get; private set; }
        public int SignatureCount { get; private set; }

        public int DisposedKeys => _client.DisposeCount;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("loadcertificate"))
            {
                LoadCount++;
                return CreateResponse(IsAvailable
                    ? new LoadCertificateResponseDto(LoadCertificateResponseStatus.CertificateLoaded, null,
                        Convert.ToBase64String(ExportPublic()))
                    : new LoadCertificateResponseDto(LoadCertificateResponseStatus.CertificateNotLoadedUnauthorized,
                        null, null));
            }

            SignatureCount++;
            if (FailingSignatures > 0)
            {
                FailingSignatures--;
                return CreateResponse(new SignHashResponseDto(SignHashResponseStatus.HashNotSignedError, 0, "broken", ""));
            }

            var signRequest = await request.Content!.ReadFromJsonAsync<SignHashRequestDto>(cancellationToken);
            var signature = _key.SignHash(Convert.FromBase64String(signRequest!.Hash));
            return CreateResponse(new SignHashResponseDto(SignHashResponseStatus.HashSigned, 0, "",
                Convert.ToBase64String(signature)));
        }

        private byte[] ExportPublic()
        {
            using var certificate = X509CertificateLoader.LoadCertificate(_certificate.RawData);
            return LoadCertificateResponseDto.Export(certificate, LoadCertificateFormat.Pkcs12);
        }

        private static HttpResponseMessage CreateResponse<T>(T content) =>
            new(HttpStatusCode.OK) { Content = JsonContent.Create(content) };

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _certificate.Dispose();
                _key.Dispose();
            }

            base.Dispose(disposing);
        }

        /// <summary>
        /// Stays usable when disposed, private keys dispose their client but all instances of the certificate share this one.
        /// </summary>
        private sealed class SharedHttpClient : HttpClient
        {
            public SharedHttpClient(HttpMessageHandler handler) : base(handler, false)
            {
                BaseAddress = new Uri("http://localhost");
            }

            public int DisposeCount { get; private set; }

            protected override void Dispose(bool disposing) => DisposeCount++;
        }
    }
}
