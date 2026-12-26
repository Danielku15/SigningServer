using System;
using System.Runtime.InteropServices;
using FluentAssertions;

namespace SigningServer.Test;

/// <summary>
/// Lets Windows check signatures.
/// </summary>
internal static class WinTrust
{
    private const uint NoUserInterface = 2;
    private const uint VerifyFile = 1;
    private const uint OpenState = 1;
    private const uint CloseState = 2;

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

    /// <summary>
    /// The digest is right in all these cases, but the certificate of the tests is not trusted on every computer.
    /// </summary>
    private static readonly uint[] ValidResults =
    [
        0,
        0x800B0109, // CERT_E_UNTRUSTEDROOT
        0x800B0111, // TRUST_E_EXPLICIT_DISTRUST
        0x800B0004, // TRUST_E_SUBJECT_NOT_TRUSTED
        0x80092026  // CRYPT_E_SECURITY_SETTINGS
    ];

    public static void ShouldHaveValidSignature(string fileName)
    {
        ValidResults.Should().Contain(Verify(fileName), "Windows has to accept the signature of {0}", fileName);
    }

    private static uint Verify(string fileName)
    {
        var file = new FileInfo { Size = (uint)Marshal.SizeOf<FileInfo>(), Path = fileName };
        var filePointer = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfo>());
        Marshal.StructureToPtr(file, filePointer, false);
        try
        {
            var data = new TrustData
            {
                Size = (uint)Marshal.SizeOf<TrustData>(), UserInterface = NoUserInterface, Choice = VerifyFile, File = filePointer, StateAction = OpenState
            };
            var result = WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, ref data);
            data.StateAction = CloseState;
            WinVerifyTrust(IntPtr.Zero, GenericVerifyV2, ref data);
            return result;
        }
        finally
        {
            Marshal.DestroyStructure<FileInfo>(filePointer);
            Marshal.FreeHGlobal(filePointer);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern uint WinVerifyTrust(IntPtr window, in Guid action, ref TrustData data);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FileInfo
    {
        public uint Size;
        public string Path;
        public IntPtr Handle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UserInterface;
        public uint RevocationChecks;
        public uint Choice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UserInterfaceContext;
        public IntPtr SignatureSettings;
    }
}
