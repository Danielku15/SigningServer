using System;
using System.Formats.Asn1;
using System.Linq;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Timestamps;

/// <summary>
/// Requests timestamps with the older Authenticode protocol. The server chooses the hash algorithm.
/// </summary>
public sealed class AuthenticodeTimestampServer(HttpClient client, Uri address) : HttpTimestampServer(client, address)
{
    private static readonly Asn1Tag Context0 = new(TagClass.ContextSpecific, 0);

    private protected override async Task<Timestamp> RequestAsync(byte[] signature, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken)
    {
        var request = Encoding.ASCII.GetBytes(Convert.ToBase64String(CreateRequest(signature)));
        var (response, signedData) = Decode(await PostAsync("application/octet-stream", request, cancellationToken));
        Validate(signedData, signature);
        return new Timestamp(ObjectIdentifiers.CounterSignature, ReadSignerInfo(response), [.. signedData.Certificates]);
    }

    internal static byte[] CreateRequest(byte[] signature)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(ObjectIdentifiers.AuthenticodeTimestampRequest);
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(ObjectIdentifiers.Data);
                using (writer.PushSequence(Context0))
                {
                    writer.WriteOctetString(signature);
                }
            }
        }

        return writer.Encode();
    }

    private static (byte[] Encoded, SignedCms SignedData) Decode(byte[] response)
    {
        try
        {
            var encoded = Convert.FromBase64String(Encoding.ASCII.GetString(response).TrimEnd('\0'));
            var signedData = new SignedCms();
            signedData.Decode(encoded);
            return (encoded, signedData);
        }
        catch (Exception e) when (e is FormatException or CryptographicException)
        {
            throw new TimestampException("The answer is not a timestamp", e) { IsTransient = true };
        }
    }

    private static void Validate(SignedCms signedData, byte[] signature)
    {
        if (signedData.ContentInfo.ContentType.Value != ObjectIdentifiers.Data ||
            !signedData.ContentInfo.Content.AsSpan().SequenceEqual(signature) ||
            signedData.SignerInfos.Count != 1)
        {
            throw new TimestampException("The timestamp does not match the request");
        }

        var signer = signedData.SignerInfos[0];
        try
        {
            signer.CheckSignature(verifySignatureOnly: true);
        }
        catch (CryptographicException e)
        {
            throw new TimestampException($"The signature of the timestamp is not valid: {e.Message}", e);
        }

        var certificate = signer.Certificate!;
        if (!certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                .Any(e => e.EnhancedKeyUsages[ObjectIdentifiers.TimeStamping] != null))
        {
            throw new TimestampException("The certificate of the timestamp server is not issued for timestamping");
        }

        var time = signer.SignedAttributes
            .Cast<CryptographicAttributeObject>()
            .SelectMany(attribute => attribute.Values.Cast<AsnEncodedData>())
            .OfType<Pkcs9SigningTime>()
            .FirstOrDefault()?.SigningTime;
        if (time == null || time < certificate.NotBefore.ToUniversalTime() || time > certificate.NotAfter.ToUniversalTime())
        {
            throw new TimestampException("The certificate of the timestamp server is not valid at the time of the timestamp");
        }
    }

    /// <summary>
    /// Gets the unchanged bytes of the only <c>SignerInfo</c>.
    /// </summary>
    private static byte[] ReadSignerInfo(byte[] response)
    {
        var contentInfo = new AsnReader(response, AsnEncodingRules.BER).ReadSequence();
        contentInfo.ReadObjectIdentifier();
        var signedData = contentInfo.ReadSequence(Context0).ReadSequence();
        ReadOnlyMemory<byte> signerInfos = default;
        while (signedData.HasData)
        {
            signerInfos = signedData.ReadEncodedValue();
        }

        return new AsnReader(signerInfos, AsnEncodingRules.BER).ReadSetOf().ReadEncodedValue().ToArray();
    }
}
