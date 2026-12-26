using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Timestamps;

/// <summary>
/// Requests timestamps with the protocol of RFC 3161.
/// </summary>
public sealed class Rfc3161TimestampServer(HttpClient client, Uri address) : HttpTimestampServer(client, address)
{
    private const int NonceSize = 16;

    private enum Status
    {
        Granted = 0,
        GrantedWithModifications = 1
    }

    [Flags]
    private enum FailureInfo
    {
        BadAlgorithm = 1 << 0,
        BadRequest = 1 << 2,
        BadDataFormat = 1 << 5,
        TimeNotAvailable = 1 << 14,
        UnacceptedPolicy = 1 << 15,
        UnacceptedExtension = 1 << 16,
        AdditionalInformationNotAvailable = 1 << 17,
        SystemFailure = 1 << 25
    }

    /// <summary>
    /// Whether requests contain a random number, which protects against repeated answers. Windows does not send one.
    /// </summary>
    internal bool UseNonce { get; init; } = true;

    private protected override async Task<Timestamp> RequestAsync(byte[] signature, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken)
    {
        var request = Rfc3161TimestampRequest.CreateFromData(signature, hashAlgorithm, nonce: UseNonce ? CreateNonce() : default(ReadOnlyMemory<byte>?), requestSignerCertificates: true);
        var response = await PostAsync("application/timestamp-query", request.Encode(), cancellationToken);
        var token = ReadToken(response);
        try
        {
            if (!request.ProcessResponse(response, out _).VerifySignatureForData(signature, out _))
            {
                throw new TimestampException("The signature of the timestamp is not valid");
            }
        }
        catch (CryptographicException e)
        {
            throw new TimestampException($"The timestamp does not match the request: {e.Message}", e);
        }

        return new Timestamp(ObjectIdentifiers.Rfc3161CounterSignature, token, []);
    }

    /// <summary>
    /// Creates a random number whose first byte is neither zero nor negative, so that it has exactly one encoding.
    /// </summary>
    private static byte[] CreateNonce()
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        nonce[0] = (byte)(nonce[0] & 0x7F | 0x01);
        return nonce;
    }

    /// <summary>
    /// Gets the unchanged bytes of the token.
    /// </summary>
    private static byte[] ReadToken(byte[] response)
    {
        try
        {
            var reader = new AsnReader(response, AsnEncodingRules.BER).ReadSequence();
            var statusInfo = reader.ReadSequence();
            var status = (Status)(int)statusInfo.ReadInteger();
            return status is Status.Granted or Status.GrantedWithModifications
                ? reader.ReadEncodedValue().ToArray()
                : throw CreateRejection(statusInfo);
        }
        catch (Exception e) when (e is AsnContentException or OverflowException)
        {
            throw new TimestampException("The answer is not a timestamp", e) { IsTransient = true };
        }
    }

    private static TimestampException CreateRejection(AsnReader statusInfo)
    {
        var reasons = new List<string>();
        if (statusInfo.HasData && statusInfo.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            var texts = statusInfo.ReadSequence();
            while (texts.HasData)
            {
                reasons.Add(texts.ReadCharacterString(UniversalTagNumber.UTF8String));
            }
        }

        var failure = statusInfo.HasData ? statusInfo.ReadNamedBitListValue<FailureInfo>() : 0;
        reasons.Add(failure.ToString());
        return new TimestampException($"The request was rejected: {string.Join(", ", reasons)}")
        {
            IsTransient = (failure & (FailureInfo.TimeNotAvailable | FailureInfo.SystemFailure)) != 0
        };
    }
}
