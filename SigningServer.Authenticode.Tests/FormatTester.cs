using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using FluentAssertions;
using SigningServer.Authenticode.Formats;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Tests;

/// <summary>
/// Runs a format on files in memory.
/// </summary>
internal sealed class FormatTester(IAuthenticodeFormat format)
{
    public static AuthenticodeSigner Rsa { get; } =
        new(TestCertificates.Rsa, TestCertificates.GetPrivateKey(TestCertificates.Rsa), HashAlgorithmName.SHA256);

    public static AuthenticodeSigner Ecdsa { get; } =
        new(TestCertificates.EcP256, TestCertificates.GetPrivateKey(TestCertificates.EcP256), HashAlgorithmName.SHA512);

    private static AuthenticodeSigner Expired { get; } =
        new(TestCertificates.Expired, TestCertificates.GetPrivateKey(TestCertificates.Expired), HashAlgorithmName.SHA256);

    public async Task<byte[]> SignAsync(byte[] bytes, AuthenticodeSigner? signer = null)
    {
        using var file = ToStream(bytes);
        await format.SignAsync(file, signer ?? Rsa, default);
        return file.ToArray();
    }

    public byte[] RemoveSignature(byte[] bytes)
    {
        using var file = ToStream(bytes);
        format.RemoveSignature(file);
        return file.ToArray();
    }

    public bool IsSigned(byte[] bytes) => format.IsSigned(new MemoryStream(bytes));

    public void ShouldBeRejected(byte[] bytes, string message)
    {
        var sign = () => SignAsync(bytes);
        sign.Should().ThrowAsync<InvalidDataException>().WithMessage(message).Wait();
    }

    public async Task ShouldBeUnchangedIfSigningFails(byte[] bytes)
    {
        using var file = ToStream(bytes);
        var sign = () => format.SignAsync(file, Expired, default);
        await sign.Should().ThrowAsync<CryptographicException>();
        file.ToArray().Should().Equal(bytes);
    }

    /// <summary>
    /// Creates a stream which can grow.
    /// </summary>
    private static MemoryStream ToStream(byte[] bytes)
    {
        var stream = new MemoryStream();
        stream.Write(bytes);
        return stream;
    }
}
