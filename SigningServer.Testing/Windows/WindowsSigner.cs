using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static SigningServer.Testing.Windows.NativeMethods;

namespace SigningServer.Testing.Windows;

/// <summary>
/// Signs files with the functions of Windows. They are the reference for the managed implementation.
/// </summary>
/// <remarks>
/// SignerSignEx3 is not documented by Microsoft. The parameters are known from https://vcsjones.dev/azure-signtool/.
/// </remarks>
[SupportedOSPlatform("windows")]
public static class WindowsSigner
{
    private const int BadKey = unchecked((int)0x80090003);

    /// <summary>
    /// Signs the file. Windows finds the issuers of the certificate in the certificate stores.
    /// </summary>
    /// <param name="fileName">The file. Its extension has to be the one of its format.</param>
    /// <param name="certificate">The certificate.</param>
    /// <param name="privateKey">The private key, RSA or ECDSA. It can be independent of the certificate stores.</param>
    /// <param name="hashAlgorithm">The algorithm for all digests.</param>
    /// <param name="timestampServer">The timestamp server. SHA-1 signatures use the older protocol, all others RFC 3161.</param>
    /// <exception cref="Win32Exception">Windows refuses to sign the file.</exception>
    public static void Sign(string fileName, X509Certificate2 certificate, AsymmetricAlgorithm privateKey, HashAlgorithmName hashAlgorithm, string? timestampServer)
    {
        using var memory = new UnmanagedMemory();
        var subject = memory.Add(new SignerSubjectInfo
        {
            Size = Marshal.SizeOf<SignerSubjectInfo>(), Index = memory.Add(0), Choice = SubjectFile,
            Subject = memory.Add(new SignerFileInfo { Size = Marshal.SizeOf<SignerFileInfo>(), FileName = fileName })
        });
        var signingCertificate = memory.Add(new SignerCertificate
        {
            Size = Marshal.SizeOf<SignerCertificate>(), Choice = CertificateStore,
            Certificate = memory.Add(new SignerCertificateStoreInfo
            {
                Size = Marshal.SizeOf<SignerCertificateStoreInfo>(), SigningCertificate = certificate.Handle, Policy = CertificatePolicyChain
            })
        });
        var signature = memory.Add(new SignerSignatureInfo { Size = Marshal.SizeOf<SignerSignatureInfo>(), HashAlgorithm = GetAlgorithmId(hashAlgorithm), AttributeChoice = NoAttributes });
        SignCallback callback = SignDigest;
        var signInfo = memory.Add(new SignInfo { Size = Marshal.SizeOf<SignInfo>(), Callback = Marshal.GetFunctionPointerForDelegate(callback) });

        // Only packages get their timestamp together with the signature, because it is part of the digest of a bundle.
        var hashOid = CryptoConfig.MapNameToOID(hashAlgorithm.Name!)!;
        var isPackage = IsPackage(fileName);
        var parameters = new SignerSignParameters
        {
            Flags = SignWithCallback, SubjectInfo = subject, SigningCertificate = signingCertificate, SignatureInfo = signature, SignCallback = signInfo,
            TimestampFlags = isPackage ? TimestampRfc3161 : 0, TimestampAlgorithm = isPackage ? hashOid : null, TimestampServer = isPackage ? timestampServer : null
        };
        var packageData = isPackage ? memory.Add(new PackageClientData { SignerParameters = memory.Add(parameters) }) : 0;
        try
        {
            ThrowIfFailed(SignerSignEx3(parameters.Flags, subject, signingCertificate, signature, 0, parameters.TimestampFlags, parameters.TimestampAlgorithm,
                parameters.TimestampServer, 0, packageData, 0, 0, signInfo, 0));
        }
        finally
        {
            GC.KeepAlive(callback);
            GC.KeepAlive(certificate);
            if (isPackage && Marshal.PtrToStructure<PackageClientData>(packageData).State is var state and not 0)
            {
                Marshal.Release(state);
            }
        }

        if (!isPackage && timestampServer != null)
        {
            ThrowIfFailed(hashAlgorithm == HashAlgorithmName.SHA1
                ? SignerTimeStamp(subject, timestampServer, 0, 0)
                : SignerTimeStampEx2(TimestampRfc3161, subject, timestampServer, hashOid, 0, 0, 0));
        }

        int SignDigest(nint _, nint extra, uint algorithm, byte[] digest, uint digestSize, ref CryptBlob result)
        {
            try
            {
                var value = privateKey switch
                {
                    RSA rsa => rsa.SignHash(digest, hashAlgorithm, RSASignaturePadding.Pkcs1),
                    ECDsa ecdsa => ecdsa.SignHash(digest, DSASignatureFormat.Rfc3279DerSequence),
                    _ => throw new NotSupportedException()
                };
                result.Data = Marshal.AllocHGlobal(value.Length); // released by Windows
                result.Size = value.Length;
                Marshal.Copy(value, 0, result.Data, value.Length);
                return 0;
            }
            catch (Exception)
            {
                return BadKey;
            }
        }
    }

    /// <summary>
    /// Removes the first signature of an executable.
    /// </summary>
    /// <exception cref="Win32Exception">The file has no signature.</exception>
    public static void RemoveImageSignature(string fileName)
    {
        using var file = new FileStream(fileName, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
        if (!ImageRemoveCertificate(file.SafeFileHandle, 0))
        {
            throw new Win32Exception();
        }
    }

    private static bool IsPackage(string fileName) => Path.GetExtension(fileName).ToLowerInvariant()
        is ".appx" or ".msix" or ".appxbundle" or ".msixbundle" or ".eappx" or ".emsix" or ".eappxbundle" or ".emsixbundle";

    private static uint GetAlgorithmId(HashAlgorithmName hashAlgorithm) => hashAlgorithm.Name switch
    {
        "MD5" => 0x8003,
        "SHA1" => 0x8004,
        "SHA256" => 0x800C,
        "SHA384" => 0x800D,
        "SHA512" => 0x800E,
        _ => throw new NotSupportedException($"{hashAlgorithm} is not supported")
    };

    private static void ThrowIfFailed(int result)
    {
        if (result != 0)
        {
            throw new Win32Exception(result, $"0x{result:X8}: {new Win32Exception(result).Message}");
        }
    }
}
