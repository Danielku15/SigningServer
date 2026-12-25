using System;
using System.Formats.Asn1;

namespace SigningServer.Authenticode.Signatures;

/// <summary>
/// Identifies the format of a file by a GUID.
/// </summary>
internal static class SpcSipInfo
{
    public static byte[] Encode(int version, Guid format)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(version);
            writer.WriteOctetString(format.ToByteArray());
            for (var i = 0; i < 5; i++)
            {
                writer.WriteInteger(0); // reserved
            }
        }

        return writer.Encode();
    }

    public static int ReadVersion(ReadOnlyMemory<byte> encoded) =>
        (int)new AsnReader(encoded, AsnEncodingRules.BER).ReadSequence().ReadInteger();
}
