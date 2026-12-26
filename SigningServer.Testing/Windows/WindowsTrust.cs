using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using static SigningServer.Testing.Windows.NativeMethods;

namespace SigningServer.Testing.Windows;

/// <summary>
/// Lets Windows check signatures.
/// </summary>
[SupportedOSPlatform("windows")]
public static class WindowsTrust
{
    private const uint NoUserInterface = 2;
    private const uint VerifyFile = 1;
    private const uint OpenState = 1;
    private const uint CloseState = 2;

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");

    /// <summary>
    /// The digest is right in all these cases, but the certificates of the tests are not trusted.
    /// </summary>
    private static readonly uint[] ValidResults =
    [
        0,
        0x800B0109, // CERT_E_UNTRUSTEDROOT
        0x800B0111, // TRUST_E_EXPLICIT_DISTRUST
        0x800B0004, // TRUST_E_SUBJECT_NOT_TRUSTED
        0x80092026  // CRYPT_E_SECURITY_SETTINGS
    ];

    /// <summary>
    /// Checks whether the file has a signature for its content. The certificate does not have to be trusted.
    /// </summary>
    public static bool HasValidSignature(string fileName) => ValidResults.Contains(Verify(fileName));

    /// <summary>
    /// Gets the result of WinVerifyTrust.
    /// </summary>
    public static uint Verify(string fileName)
    {
        using var memory = new UnmanagedMemory();
        var data = new TrustData
        {
            Size = Marshal.SizeOf<TrustData>(), UserInterface = NoUserInterface, Choice = VerifyFile, StateAction = OpenState,
            File = memory.Add(new TrustFileInfo { Size = Marshal.SizeOf<TrustFileInfo>(), Path = fileName })
        };
        var result = WinVerifyTrust(0, GenericVerifyV2, ref data);
        data.StateAction = CloseState;
        WinVerifyTrust(0, GenericVerifyV2, ref data);
        return result;
    }
}
