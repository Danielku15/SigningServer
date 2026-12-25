using System;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace SigningServer.Authenticode.Signatures;

internal static class AsnWriterExtensions
{
    /// <summary>Writes an <c>AlgorithmIdentifier</c> with NULL parameters.</summary>
    public static void WriteAlgorithmIdentifier(this AsnWriter writer, string algorithm)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(algorithm);
            writer.WriteNull();
        }
    }

    /// <inheritdoc cref="WriteAlgorithmIdentifier(AsnWriter, string)" />
    public static void WriteAlgorithmIdentifier(this AsnWriter writer, HashAlgorithmName algorithm) =>
        writer.WriteAlgorithmIdentifier(CryptoConfig.MapNameToOID(algorithm.Name!) ??
                                        throw new NotSupportedException($"The hash algorithm {algorithm} is not supported"));

    /// <summary>Writes an <c>Attribute</c> with a single value.</summary>
    public static void WriteAttribute(this AsnWriter writer, string type, Action<AsnWriter> writeValue)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(type);
            using (writer.PushSetOf())
            {
                writeValue(writer);
            }
        }
    }
}
