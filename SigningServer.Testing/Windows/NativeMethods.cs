using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SigningServer.Testing.Windows;

/// <summary>
/// Functions and structures of mssign32.dll, wintrust.dll and imagehlp.dll.
/// </summary>
internal static class NativeMethods
{
    public const uint SubjectFile = 1; // SIGNER_SUBJECT_FILE
    public const uint CertificateStore = 2; // SIGNER_CERT_STORE
    public const uint CertificatePolicyChain = 2; // SIGNER_CERT_POLICY_CHAIN
    public const uint NoAttributes = 0; // SIGNER_NO_ATTR
    public const uint SignWithCallback = 0x400;
    public const uint TimestampRfc3161 = 2; // SIGNER_TIMESTAMP_RFC3161

    [DllImport("mssign32.dll", CharSet = CharSet.Unicode)]
    public static extern int SignerSignEx3(uint flags, nint subjectInfo, nint signingCertificate, nint signatureInfo, nint providerInfo, uint timestampFlags,
        [MarshalAs(UnmanagedType.LPStr)] string? timestampAlgorithm, string? timestampServer, nint requestAttributes, nint sipData, nint context, nint cryptoPolicy, nint signInfo, nint reserved);

    [DllImport("mssign32.dll", CharSet = CharSet.Unicode)]
    public static extern int SignerTimeStamp(nint subjectInfo, string timestampServer, nint requestAttributes, nint sipData);

    [DllImport("mssign32.dll", CharSet = CharSet.Unicode)]
    public static extern int SignerTimeStampEx2(uint flags, nint subjectInfo, string timestampServer, [MarshalAs(UnmanagedType.LPStr)] string algorithm, nint requestAttributes, nint sipData, nint context);

    [DllImport("wintrust.dll")]
    public static extern uint WinVerifyTrust(nint window, in Guid action, ref TrustData data);

    [DllImport("imagehlp.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ImageRemoveCertificate(SafeFileHandle file, uint index);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate int SignCallback(nint certificate, nint extra, uint algorithm, [MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 4)] byte[] digest, uint digestSize, ref CryptBlob result);

    [StructLayout(LayoutKind.Sequential)]
    public struct CryptBlob
    {
        public int Size;
        public nint Data;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct SignerFileInfo
    {
        public int Size;
        public string FileName;
        public nint Handle;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SignerSubjectInfo
    {
        public int Size;
        public nint Index;
        public uint Choice;
        public nint Subject;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SignerCertificateStoreInfo
    {
        public int Size;
        public nint SigningCertificate;
        public uint Policy;
        public nint Store;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SignerCertificate
    {
        public int Size;
        public uint Choice;
        public nint Certificate;
        public nint Window;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SignerSignatureInfo
    {
        public int Size;
        public uint HashAlgorithm;
        public uint AttributeChoice;
        public nint Attributes;
        public nint AuthenticatedAttributes;
        public nint UnauthenticatedAttributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SignInfo
    {
        public int Size;
        public nint Callback;
        public nint Data;
    }

    /// <summary>The parameters of SignerSignEx3, which are needed again for packages.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct SignerSignParameters
    {
        public uint Flags;
        public nint SubjectInfo;
        public nint SigningCertificate;
        public nint SignatureInfo;
        public nint ProviderInfo;
        public uint TimestampFlags;
        [MarshalAs(UnmanagedType.LPStr)] public string? TimestampAlgorithm;
        [MarshalAs(UnmanagedType.LPWStr)] public string? TimestampServer;
        public nint RequestAttributes;
        public nint SignCallback;
        public nint Context;
        public nint CryptoPolicy;
        public nint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PackageClientData
    {
        public nint SignerParameters;
        public nint State;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct TrustFileInfo
    {
        public int Size;
        public string Path;
        public nint Handle;
        public nint KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TrustData
    {
        public int Size;
        public nint PolicyCallbackData;
        public nint SipClientData;
        public uint UserInterface;
        public uint RevocationChecks;
        public uint Choice;
        public nint File;
        public uint StateAction;
        public nint StateData;
        public nint UrlReference;
        public uint ProviderFlags;
        public uint UserInterfaceContext;
        public nint SignatureSettings;
    }
}
