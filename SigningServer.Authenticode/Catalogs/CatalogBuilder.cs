using System;
using System.Collections.Generic;
using System.Formats.Asn1;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using SigningServer.Authenticode.Formats;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.Catalogs;

/// <summary>
/// Creates catalogs of version 2 for PE images (Docs/authenticode/catalog.md).
/// </summary>
internal sealed class CatalogBuilder
{
    /// <summary>
    /// The attribute is signed, is plain text and has a name.
    /// </summary>
    private const int TextAttributeFlags = 0x10010001;

    /// <summary>
    /// <c>SpcPeImageData</c> with the flags for resources and the import address table, which have no meaning anymore.
    /// </summary>
    private static readonly byte[] ImageData = [0x30, 0x0A, 0x03, 0x02, 0x05, 0xA0, 0xA0, 0x04, 0xA2, 0x02, 0x80, 0x00];

    private readonly SortedDictionary<byte[], byte[]?> _members = new(Comparer<byte[]>.Create((a, b) => a.AsSpan().SequenceCompareTo(b)));
    private readonly List<(string Name, string Value)> _attributes = [];

    public bool IsEmpty => _members.Count == 0;

    public void AddAttribute(string name, string value) => _attributes.Add((name, value));

    /// <summary>
    /// Adds an image. It is found by both digests, but only the entry with the SHA-256 digest protects it.
    /// </summary>
    /// <exception cref="InvalidDataException">The file is not a PE image.</exception>
    public void AddImage(Stream image)
    {
        var digest = PortableExecutableFormat.ComputeDigest(image, HashAlgorithmName.SHA256);
        _members[digest] = new SpcIndirectDataContent(ObjectIdentifiers.SpcPeImageData, ImageData, HashAlgorithmName.SHA256, digest)
            .ToSignedContent().Encoded;
        _members[PortableExecutableFormat.ComputeDigest(image, HashAlgorithmName.SHA1)] = null;
    }

    public SignedContent Build(DateTimeOffset time)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(ObjectIdentifiers.CatalogList);
            }

            writer.WriteOctetString(SHA256.HashData(_members.Keys.SelectMany(digest => digest).ToArray()).AsSpan(0, 16)); // identifier of the list
            writer.WriteUtcTime(time);
            writer.WriteAlgorithmIdentifier(ObjectIdentifiers.CatalogListMember2);
            using (writer.PushSequence())
            {
                foreach (var (digest, indirectData) in _members)
                {
                    WriteMember(writer, digest, indirectData);
                }
            }

            if (_attributes.Count > 0)
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                using (writer.PushSequence())
                {
                    foreach (var (name, value) in _attributes)
                    {
                        WriteAttribute(writer, name, value);
                    }
                }
            }
        }

        return new SignedContent(ObjectIdentifiers.CertificateTrustList, writer.Encode());
    }

    private static void WriteMember(AsnWriter writer, byte[] digest, byte[]? indirectData)
    {
        using (writer.PushSequence())
        {
            writer.WriteOctetString(digest);
            using (writer.PushSetOf())
            {
                writer.WriteAttribute(ObjectIdentifiers.CatalogMemberInfo2, w => w.WriteNull(new Asn1Tag(TagClass.ContextSpecific, 0)));
                if (indirectData != null)
                {
                    writer.WriteAttribute(ObjectIdentifiers.SpcIndirectData, w => w.WriteEncodedValue(indirectData));
                }
            }
        }
    }

    private static void WriteAttribute(AsnWriter writer, string name, string value)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(ObjectIdentifiers.CatalogNameValue);
            using (writer.PushOctetString())
            using (writer.PushSequence())
            {
                writer.WriteCharacterString(UniversalTagNumber.BMPString, name);
                writer.WriteInteger(TextAttributeFlags);
                writer.WriteOctetString(Encoding.Unicode.GetBytes(value + '\0'));
            }
        }
    }
}
