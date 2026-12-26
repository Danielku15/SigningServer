using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using SigningServer.Core;

namespace SigningServer.MsSign;

/// <summary>
/// Signs encrypted app packages with the APIs of Windows, because their format is not documented.
/// </summary>
public class EncryptedAppPackageSigningTool(ILogger<EncryptedAppPackageSigningTool> logger) : ISigningTool
{
    private static readonly HashSet<string> SupportedExtensions =
        new(StringComparer.OrdinalIgnoreCase) { ".eappx", ".eappxbundle", ".emsix", ".emsixbundle" };

    private static readonly Dictionary<string, (uint AlgorithmId, string Oid, HashAlgorithmName Name)> HashAlgorithms =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["SHA256"] = (Win32.CALG_SHA_256, Win32.OID_OIWSEC_SHA256, HashAlgorithmName.SHA256),
            ["SHA384"] = (Win32.CALG_SHA_384, Win32.OID_OIWSEC_SHA384, HashAlgorithmName.SHA384),
            ["SHA512"] = (Win32.CALG_SHA_512, Win32.OID_OIWSEC_SHA512, HashAlgorithmName.SHA512)
        };

    /// <inheritdoc />
    public string FormatName => "Encrypted App Packages";

    /// <inheritdoc />
    public IReadOnlyList<string> SupportedFileExtensions => SupportedExtensions.ToArray();

    /// <inheritdoc />
    public IReadOnlyList<string> SupportedHashAlgorithms => HashAlgorithms.Keys.ToArray();

    /// <inheritdoc />
    public bool IsFileSupported(string fileName) => SupportedExtensions.Contains(Path.GetExtension(fileName));

    /// <inheritdoc />
    /// <remarks>
    /// Works for all formats which can be signed on Windows.
    /// </remarks>
    public ValueTask<bool> IsFileSignedAsync(string inputFileName, CancellationToken cancellationToken)
    {
        using var winTrustFileInfo = new UnmanagedStruct<Win32.WINTRUST_FILE_INFO>(
            new Win32.WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<Win32.WINTRUST_FILE_INFO>(),
                pcwszFilePath = inputFileName,
                hFile = IntPtr.Zero,
                pgKnownSubject = IntPtr.Zero
            });
        var winTrustData = new Win32.WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<Win32.WINTRUST_DATA>(),
            pPolicyCallbackData = IntPtr.Zero,
            pSIPClientData = IntPtr.Zero,
            dwUIChoice = Win32.WinTrustDataUIChoice.None,
            fdwRevocationChecks = Win32.WinTrustDataRevocationChecks.None,
            dwUnionChoice = Win32.WinTrustDataUnionChoice.File,
            dwStateAction = Win32.WinTrustDataStateAction.Verify,
            hWVTStateData = IntPtr.Zero,
            pwszURLReference = IntPtr.Zero,
            dwUIContext = 0,
            union = { pFile = winTrustFileInfo.Pointer }
        };

        var actionId = new Guid(Win32.WINTRUST_ACTION_GENERIC_VERIFY_V2);
        var result = Win32.WinVerifyTrust(IntPtr.Zero, actionId, winTrustData);
        logger.LogTrace($"WinVerifyTrust returned {result}");

        switch (result)
        {
            case Win32.WinVerifyTrustResult.Success:
                return ValueTask.FromResult(true);
            case Win32.WinVerifyTrustResult.FileNotSigned:
                var dwLastError = (uint)Marshal.GetLastWin32Error();
                switch (dwLastError)
                {
                    case (uint)Win32.WinVerifyTrustResult.FileNotSigned:
                        return ValueTask.FromResult(false);
                    case (uint)Win32.WinVerifyTrustResult.SubjectFormUnknown:
                        return ValueTask.FromResult(true);
                    case (uint)Win32.WinVerifyTrustResult.ProviderUnknown:
                        return ValueTask.FromResult(true);
                    default:
                        return ValueTask.FromResult(false);
                }

            case Win32.WinVerifyTrustResult.UntrustedRoot:
                return ValueTask.FromResult(true);

            case Win32.WinVerifyTrustResult.SubjectExplicitlyDistrusted:
                return ValueTask.FromResult(true);

            case Win32.WinVerifyTrustResult.SubjectNotTrusted:
                return ValueTask.FromResult(true);

            case Win32.WinVerifyTrustResult.LocalSecurityOption:
                return ValueTask.FromResult(true);

            default:
                return ValueTask.FromResult(false);
        }
    }

    /// <inheritdoc />
    public async ValueTask<SignFileResponse> SignFileAsync(SignFileRequest signFileRequest, CancellationToken cancellationToken)
    {
        var isSigned = await IsFileSignedAsync(signFileRequest.InputFilePath, cancellationToken);
        if (isSigned && !signFileRequest.OverwriteSignature)
        {
            logger.LogTrace("File {File} is already signed, abort signing", signFileRequest.InputFilePath);
            return SignFileResponse.FileAlreadySignedError;
        }

        if (!HashAlgorithms.TryGetValue(signFileRequest.HashAlgorithm ?? "", out var algId))
        {
            algId = HashAlgorithms["SHA256"];
        }

        var certificate = await signFileRequest.Certificate.Value;
        var privateKey = await signFileRequest.PrivateKey.Value;
        using var signerFileInfo = new UnmanagedStruct<Win32.SIGNER_FILE_INFO>(new Win32.SIGNER_FILE_INFO
        {
            cbSize = (uint)Marshal.SizeOf<Win32.SIGNER_FILE_INFO>(),
            pwszFileName = signFileRequest.InputFilePath,
            hFile = IntPtr.Zero
        });
        using var dwIndex = new UnmanagedStruct<uint>(0);
        using var signerSubjectInfo = new UnmanagedStruct<Win32.SIGNER_SUBJECT_INFO>(
            new Win32.SIGNER_SUBJECT_INFO
            {
                cbSize = (uint)Marshal.SizeOf<Win32.SIGNER_SUBJECT_INFO>(),
                pdwIndex = dwIndex.Pointer,
                dwSubjectChoice = Win32.SIGNER_SUBJECT_FILE,
                union = { pSignerFileInfo = signerFileInfo.Pointer }
            });
        using var signerCertStoreInfo = new UnmanagedStruct<Win32.SIGNER_CERT_STORE_INFO>(
            new Win32.SIGNER_CERT_STORE_INFO
            {
                cbSize = (uint)Marshal.SizeOf<Win32.SIGNER_CERT_STORE_INFO>(),
                pSigningCert = certificate.Handle,
                dwCertPolicy = Win32.SIGNER_CERT_POLICY_CHAIN,
                hCertStore = IntPtr.Zero
            });
        using var signerCert = new UnmanagedStruct<Win32.SIGNER_CERT>(
            new Win32.SIGNER_CERT
            {
                cbSize = (uint)Marshal.SizeOf<Win32.SIGNER_CERT>(),
                dwCertChoice = Win32.SIGNER_CERT_STORE,
                union = { pSpcChainInfo = signerCertStoreInfo.Pointer },
                hwnd = IntPtr.Zero
            });
        using var signerSignatureInfo = new UnmanagedStruct<Win32.SIGNER_SIGNATURE_INFO>(
            new Win32.SIGNER_SIGNATURE_INFO
            {
                cbSize = (uint)Marshal.SizeOf<Win32.SIGNER_SIGNATURE_INFO>(),
                algidHash = algId.AlgorithmId,
                dwAttrChoice = Win32.SIGNER_NO_ATTR,
                union = { pAttrAuthcode = IntPtr.Zero },
                psAuthenticated = IntPtr.Zero,
                psUnauthenticated = IntPtr.Zero
            });

        var result = Sign(algId.Name, algId.Oid, signFileRequest.TimestampServer, signerSubjectInfo.Pointer, signerCert.Pointer,
            signerSignatureInfo.Pointer, privateKey);
        if (result != Win32.S_OK)
        {
            var error = result == Win32.ERROR_BAD_FORMAT
                ? $"The package cannot be signed. Its publisher has to be the subject of the certificate '{certificate.Subject}', and the hash algorithm has to be the one of the package"
                : new Win32Exception(result).Message;
            logger.LogError("Signing of {File} failed: {Error} (0x{Result:X8})", signFileRequest.InputFilePath, error, result);
            return new SignFileResponse(SignFileResponseStatus.FileNotSignedError, error, null);
        }

        logger.LogTrace("File {File} successfully signed", signFileRequest.InputFilePath);
        return new SignFileResponse(isSigned ? SignFileResponseStatus.FileResigned : SignFileResponseStatus.FileSigned, string.Empty,
            [new SignFileResponseFileInfo(signFileRequest.OriginalFileName, signFileRequest.InputFilePath)]);
    }

    private int Sign(
        HashAlgorithmName hashAlgorithmName,
        string timestampHashOid,
        string? timestampServer,
        /*PSIGNER_SUBJECT_INFO*/ IntPtr signerSubjectInfo,
        /*PSIGNER_CERT*/ IntPtr signerCert,
        /*PSIGNER_SIGNATURE_INFO*/ IntPtr signerSignatureInfo,
        AsymmetricAlgorithm privateKey)
    {
        int SignCallback(IntPtr pCertContext, IntPtr pvExtra, uint algId, byte[] pDigestToSign, uint dwDigestToSign,
            ref Win32.CRYPTOAPI_BLOB blob)
        {
            byte[] digest;
            try
            {
                switch (privateKey)
                {
                    case ECDsa ecdsa:
                        digest = ecdsa.SignHash(pDigestToSign, DSASignatureFormat.Rfc3279DerSequence);
                        break;
                    case RSA rsa:
                        digest = rsa.SignHash(pDigestToSign, hashAlgorithmName, RSASignaturePadding.Pkcs1);
                        break;
                    default:
                        return Win32.E_INVALIDARG;
                }
            }
            catch (Exception e)
            {
                var hr = e.HResult != 0 ? e.HResult : Win32.NTE_BAD_KEY;
                logger.LogError(e, "Failed to sign data reporting {hr}", hr);
                return hr;
            }

            var resultPtr = Marshal.AllocHGlobal(digest.Length);
            Marshal.Copy(digest, 0, resultPtr, digest.Length);
            blob.pbData = resultPtr;
            blob.cbData = (uint)digest.Length;
            return 0;
        }

        Win32.SignCallback callbackDelegate = SignCallback;

        using var unmanagedSignerParams = new UnmanagedStruct<Win32.SIGNER_SIGN_EX3_PARAMS>();
        using var unmanagedSignInfo = new UnmanagedStruct<Win32.SIGN_INFO>(new Win32.SIGN_INFO
        {
            cbSize = (uint)Marshal.SizeOf<Win32.SIGN_INFO>(),
            callback = Marshal.GetFunctionPointerForDelegate(callbackDelegate),
            pvOpaque = IntPtr.Zero
        });
        using var unmanagedSipData = new UnmanagedStruct<Win32.APPX_SIP_CLIENT_DATA>(new Win32.APPX_SIP_CLIENT_DATA
        {
            pSignerParams = unmanagedSignerParams.Pointer, pAppxSipState = IntPtr.Zero
        });
        var signerParams = new Win32.SIGNER_SIGN_EX3_PARAMS
        {
            dwFlags = Win32.SIGN_CALLBACK_UNDOCUMENTED,
            pSubjectInfo = signerSubjectInfo,
            pSigningCert = signerCert,
            pSignatureInfo = signerSignatureInfo,
            pProviderInfo = IntPtr.Zero,
            psRequest = IntPtr.Zero,
            pCryptoPolicy = IntPtr.Zero,
            pSignCallback = unmanagedSignInfo.Pointer,
            pwszTimestampURL = string.IsNullOrWhiteSpace(timestampServer) ? null : timestampServer,
            dwTimestampFlags = Win32.SIGNER_TIMESTAMP_RFC3161,
            pszTimestampAlgorithmOid = timestampHashOid
        };
        unmanagedSignerParams.Fill(signerParams);

        var hr = Win32.SignerSignEx3(
            signerParams.dwFlags,
            signerParams.pSubjectInfo,
            signerParams.pSigningCert,
            signerParams.pSignatureInfo,
            signerParams.pProviderInfo,
            signerParams.dwTimestampFlags,
            signerParams.pszTimestampAlgorithmOid,
            signerParams.pwszTimestampURL,
            signerParams.psRequest,
            unmanagedSipData.Pointer,
            signerParams.pSignerContext,
            signerParams.pCryptoPolicy,
            signerParams.pSignCallback,
            signerParams.pReserved
        );

        if (signerParams.pSignerContext != IntPtr.Zero)
        {
            var signerContext = new IntPtr();
            Marshal.PtrToStructure(signerParams.pSignerContext, signerContext);
            Win32.SignerFreeSignerContext(signerContext);
        }

        var appxSip = Marshal.PtrToStructure<Win32.APPX_SIP_CLIENT_DATA>(unmanagedSipData.Pointer);
        if (appxSip.pAppxSipState != IntPtr.Zero)
        {
            Marshal.Release(appxSip.pAppxSipState);
        }

        return hr;
    }
}
