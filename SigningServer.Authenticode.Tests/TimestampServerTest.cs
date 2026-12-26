using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using FluentAssertions;
using NUnit.Framework;
using SigningServer.Authenticode.Timestamps;

namespace SigningServer.Authenticode.Tests;

public class TimestampServerTest
{
    private static readonly byte[] Signature = RandomNumberGenerator.GetBytes(256);

    #region RFC 3161

    [Test]
    public async Task Rfc3161_TokenIsStoredUnchanged()
    {
        var authority = new TestTimestampAuthority();

        var timestamp = await RequestRfc3161(authority);

        timestamp.AttributeType.Should().Be("1.3.6.1.4.1.311.3.3.1");
        timestamp.Certificates.Should().BeEmpty();
        Rfc3161TimestampToken.TryDecode(timestamp.AttributeValue, out var token, out var length).Should().BeTrue();
        length.Should().Be(timestamp.AttributeValue.Length);
        token!.VerifySignatureForData(Signature, out _).Should().BeTrue();
    }

    [Test]
    public async Task Rfc3161_RequestHasHashNonceAndAsksForCertificates()
    {
        var authority = new TestTimestampAuthority();

        await RequestRfc3161(authority);
        await RequestRfc3161(authority);

        var requests = authority.Requests.Select(r =>
        {
            r.Message.Method.Should().Be(HttpMethod.Post);
            r.Message.Content!.Headers.ContentType!.ToString().Should().Be("application/timestamp-query");
            Rfc3161TimestampRequest.TryDecode(r.Body, out var request, out _).Should().BeTrue();
            return request!;
        }).ToArray();
        requests[0].Version.Should().Be(1);
        requests[0].HashAlgorithmId.Value.Should().Be("2.16.840.1.101.3.4.2.2");
        requests[0].GetMessageHash().ToArray().Should().Equal(SHA384.HashData(Signature));
        requests[0].RequestSignerCertificate.Should().BeTrue();
        requests[0].RequestedPolicyId.Should().BeNull();
        requests[0].HasExtensions.Should().BeFalse();
        requests[0].GetNonce()!.Value.Length.Should().Be(16);
        requests[0].GetNonce()!.Value.ToArray().Should().NotEqual(requests[1].GetNonce()!.Value.ToArray());
    }

    [Test]
    public async Task Rfc3161_TimestampOfAnotherRequestIsRejected()
    {
        var other = Rfc3161TimestampRequest.CreateFromData(new byte[1], HashAlgorithmName.SHA384, nonce: new byte[] { 1 }, requestSignerCertificates: true);
        var authority = new TestTimestampAuthority { ModifyRequest = _ => other.Encode() };

        var request = () => RequestRfc3161(authority);

        await request.Should().ThrowAsync<TimestampException>().WithMessage("*does not match*");
        authority.Requests.Should().HaveCount(1);
    }

    [Test]
    public async Task Rfc3161_CertificateWithoutTimestampingUsageIsRejected()
    {
        var authority = new TestTimestampAuthority { Certificate = TestCertificates.Rsa };

        var request = () => RequestRfc3161(authority);

        await request.Should().ThrowAsync<TimestampException>();
        authority.Requests.Should().HaveCount(1);
    }

    [Test]
    public async Task Rfc3161_ExpiredCertificateIsRejected()
    {
        var request = () => RequestRfc3161(new TestTimestampAuthority { Certificate = TestCertificates.ExpiredTimestamping });

        await request.Should().ThrowAsync<TimestampException>();
    }

    [Test]
    public async Task Rfc3161_RejectionIsReportedWithItsReason()
    {
        var authority = new TestTimestampAuthority();
        // PKIStatusInfo { rejection, { "no" }, badAlg }
        authority.PreparedAnswers.Enqueue(() => TestTimestampAuthority.Ok(Convert.FromHexString("300F300D02010230040C026E6F03020780")));

        var request = () => RequestRfc3161(authority);

        await request.Should().ThrowAsync<TimestampException>().WithMessage("*rejected: no, BadAlgorithm");
        authority.Requests.Should().HaveCount(1);
    }

    [Test]
    public async Task Rfc3161_TemporaryRejectionIsRepeated()
    {
        var authority = new TestTimestampAuthority();
        // PKIStatusInfo { rejection, timeNotAvailable }
        authority.PreparedAnswers.Enqueue(() => TestTimestampAuthority.Ok(Convert.FromHexString("300A30080201020303010002")));

        await RequestRfc3161(authority);

        authority.Requests.Should().HaveCount(2);
    }

    #endregion

    #region Authenticode

    [Test]
    public async Task Authenticode_SignerInfoAndCertificatesAreStored()
    {
        var authority = new TestTimestampAuthority();

        var timestamp = await RequestAuthenticode(authority);

        timestamp.AttributeType.Should().Be("1.2.840.113549.1.9.6");
        timestamp.Certificates.Select(c => c.Thumbprint).Should().Equal(TestCertificates.Timestamping.Thumbprint);
    }

    [Test]
    public async Task Authenticode_RequestIsBase64OfTheSignatureValue()
    {
        var authority = new TestTimestampAuthority();

        await RequestAuthenticode(authority);

        var (message, body) = authority.Requests.Single();
        message.Content!.Headers.ContentType!.ToString().Should().Be("application/octet-stream");
        message.Headers.CacheControl!.NoCache.Should().BeTrue();
        Convert.ToHexString(Convert.FromBase64String(Encoding.ASCII.GetString(body))).Should().Be(
            "30820123060A2B060104018237030201" + "3082011306092A864886F70D010701" + "A0820104" + "04820100" + Convert.ToHexString(Signature));
    }

    /// <summary>
    /// AuthenticodeTimestamp.der is the decoded answer of http://timestamp.sectigo.com.
    /// </summary>
    [Test]
    public async Task Authenticode_AnswerOfPublicServerIsAccepted()
    {
        var hash = SHA512.HashData("example"u8);
        var answer = File.ReadAllBytes(Path.Combine(TestContext.CurrentContext.TestDirectory, "AuthenticodeTimestamp.der"));
        var authority = new TestTimestampAuthority();
        authority.PreparedAnswers.Enqueue(() => TestTimestampAuthority.Ok(Encoding.ASCII.GetBytes(Convert.ToBase64String(answer))));

        var timestamp = await RequestAuthenticode(authority, [.. hash, .. hash, .. hash, .. hash]);

        timestamp.Certificates.Should().HaveCount(3);
        answer.AsSpan().IndexOf(timestamp.AttributeValue).Should().BePositive();
    }

    [Test]
    public async Task Authenticode_TimestampOfAnotherSignatureIsRejected()
    {
        var other = AuthenticodeTimestampServer.CreateRequest(new byte[256]);
        var authority = new TestTimestampAuthority { ModifyRequest = _ => Encoding.ASCII.GetBytes(Convert.ToBase64String(other)) };

        var request = () => RequestAuthenticode(authority);

        await request.Should().ThrowAsync<TimestampException>().WithMessage("*does not match*");
        authority.Requests.Should().HaveCount(1);
    }

    [Test]
    public async Task Authenticode_CertificateWithoutTimestampingUsageIsRejected()
    {
        var request = () => RequestAuthenticode(new TestTimestampAuthority { Certificate = TestCertificates.Rsa });

        await request.Should().ThrowAsync<TimestampException>().WithMessage("*not issued for timestamping");
    }

    [Test]
    public async Task Authenticode_ExpiredCertificateIsRejected()
    {
        var request = () => RequestAuthenticode(new TestTimestampAuthority { Certificate = TestCertificates.ExpiredTimestamping });

        await request.Should().ThrowAsync<TimestampException>().WithMessage("*not valid at the time*");
    }

    #endregion

    #region Repetition

    [Test]
    public async Task ServerErrorsAreRepeatedUpToSixTimes()
    {
        var authority = new TestTimestampAuthority();
        for (var i = 0; i < 6; i++)
        {
            authority.PreparedAnswers.Enqueue(() => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        }

        var request = () => RequestRfc3161(authority);

        await request.Should().ThrowAsync<TimestampException>().WithMessage($"*{TestTimestampAuthority.Address}*503*");
        authority.Requests.Should().HaveCount(6);
    }

    [Test]
    public async Task ConnectionErrorsTimeoutsAndDamagedAnswersAreRepeated()
    {
        Func<HttpResponseMessage>[] failures =
        [
            () => throw new HttpRequestException("no connection"),
            () => throw new TaskCanceledException("timeout"),
            () => new HttpResponseMessage(HttpStatusCode.TooManyRequests),
            () => TestTimestampAuthority.Ok("<html>"u8.ToArray())
        ];

        foreach (var failure in failures)
        {
            var authority = new TestTimestampAuthority();
            authority.PreparedAnswers.Enqueue(failure);
            authority.PreparedAnswers.Enqueue(failure);

            await RequestRfc3161(authority);

            authority.Requests.Should().HaveCount(3);
        }
    }

    [Test]
    public async Task OtherHttpErrorsAreNotRepeated()
    {
        var authority = new TestTimestampAuthority();
        authority.PreparedAnswers.Enqueue(() => new HttpResponseMessage(HttpStatusCode.NotFound));

        var request = () => RequestAuthenticode(authority);

        await request.Should().ThrowAsync<TimestampException>();
        authority.Requests.Should().HaveCount(1);
    }

    [Test]
    public async Task CancellationIsNotAServerFailure()
    {
        var request = () => new Rfc3161TimestampServer(new TestTimestampAuthority().CreateClient(), TestTimestampAuthority.Address)
            .TimestampAsync(Signature, HashAlgorithmName.SHA256, new CancellationToken(true));

        await request.Should().ThrowAsync<OperationCanceledException>();
    }

    #endregion

    private static Task<Timestamp> RequestRfc3161(TestTimestampAuthority authority) =>
        new Rfc3161TimestampServer(authority.CreateClient(), TestTimestampAuthority.Address) { RetryDelay = TimeSpan.Zero }
            .TimestampAsync(Signature, HashAlgorithmName.SHA384, default);

    private static Task<Timestamp> RequestAuthenticode(TestTimestampAuthority authority, byte[]? signature = null) =>
        new AuthenticodeTimestampServer(authority.CreateClient(), TestTimestampAuthority.Address) { RetryDelay = TimeSpan.Zero }
            .TimestampAsync(signature ?? Signature, HashAlgorithmName.SHA1, default);
}
