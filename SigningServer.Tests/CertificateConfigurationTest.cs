using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using NUnit.Framework;
using SigningServer.Core;
using SigningServer.Dtos;
using SigningServer.Signing.Configuration;

namespace SigningServer.Test;

public class CertificateConfigurationTest
{
    [Test]
    public async Task CloneForSigning_SupportsSigningServer()
    {
        using var client = new HttpClient(new LoadCertificateHandler()) { BaseAddress = new Uri("http://localhost") };
        var configuration = new CertificateConfiguration
        {
            SigningServer = new SigningServerApiConfiguration { HttpClient = client }
        };

        var clone = await configuration.CloneForSigningAsync(new NullLogger<CertificateConfiguration>(),
            Mock.Of<IHardwareCertificateUnlocker>());

        clone.Certificate!.Subject.Should().Be("CN=Remote");
        clone.PrivateKey.Should().NotBeNull();
    }

    private class LoadCertificateHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var certificate = new CertificateRequest("CN=Remote", key, HashAlgorithmName.SHA256)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            using var publicCertificate = X509CertificateLoader.LoadCertificate(certificate.RawData);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new LoadCertificateResponseDto(LoadCertificateResponseStatus.CertificateLoaded, null,
                    Convert.ToBase64String(LoadCertificateResponseDto.Export(publicCertificate, LoadCertificateFormat.Pkcs12))))
            });
        }
    }
}
