using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using SigningServer.Authenticode.Timestamps;

namespace SigningServer.ClickOnce;

/// <summary>
/// Signs ClickOnce manifests (Docs/authenticode/clickonce.md).
/// </summary>
/// <remarks>
/// A manifest has two signatures by the same key. The outer one covers the manifest. Its key information contains a license
/// with the digest of the manifest and the name of the publisher, which has the second signature with certificates and timestamp.
/// </remarks>
internal sealed class ManifestSigner(X509Certificate2 certificate, RSA privateKey, IReadOnlyCollection<X509Certificate2> issuers)
{
    private const string AssemblyNamespace = "urn:schemas-microsoft-com:asm.v1";
    private const string AssemblyV2Namespace = "urn:schemas-microsoft-com:asm.v2";
    private const string AuthenticodeNamespace = "http://schemas.microsoft.com/windows/pki/2005/Authenticode";
    private const string LicenseNamespace = "urn:mpeg:mpeg21:2003:01-REL-R-NS";
    private const string RelatedDataNamespace = "http://schemas.microsoft.com/windows/rel/2005/reldata";

    /// <summary>
    /// The algorithms have these names only in ClickOnce, they are not the ones of the XML signature standard.
    /// </summary>
    private const string SignatureMethod = SignedXml.XmlDsigNamespaceUrl + "rsa-sha256";
    private const string DigestMethod = SignedXml.XmlDsigNamespaceUrl + "sha256";

    /// <summary>
    /// The server which confirms the time of the signature, or null for signatures without timestamp.
    /// </summary>
    public ITimestampServer? TimestampServer { get; init; }

    /// <summary>
    /// Signs the manifest and replaces an existing signature.
    /// </summary>
    /// <param name="manifest">The manifest. White space has to be preserved because it is signed.</param>
    /// <param name="cancellationToken">A token to support cancellation.</param>
    /// <exception cref="InvalidDataException">The file is not a ClickOnce manifest.</exception>
    /// <exception cref="CryptographicException">The certificate does not belong to the private key or its issuer is unknown.</exception>
    public async Task SignAsync(XmlDocument manifest, CancellationToken cancellationToken)
    {
        var assembly = manifest.DocumentElement!;
        if (assembly is not { LocalName: "assembly", NamespaceURI: AssemblyNamespace } ||
            assembly["assemblyIdentity", AssemblyNamespace] is not { } identity || !identity.HasAttribute("publicKeyToken"))
        {
            throw new InvalidDataException("The file is not a ClickOnce manifest");
        }

        RemoveSignature(manifest);
        using (var publicKey = certificate.GetRSAPublicKey()!)
        {
            identity.SetAttribute("publicKeyToken", StrongName.GetPublicKeyToken(publicKey.ExportParameters(false)));
        }

        var publisher = manifest.CreateElement("publisherIdentity", AssemblyV2Namespace);
        publisher.SetAttribute("name", certificate.Subject);
        publisher.SetAttribute("issuerKeyHash", GetIssuerKeyHash());
        assembly.AppendChild(publisher);

        // Both signatures are not part of the digests, so they are added afterwards.
        var manifestDigest = ComputeDigest(manifest);
        var license = CreateLicense(identity, manifestDigest);
        await SignLicenseAsync(license, cancellationToken);
        var (signature, _) = CreateSignature("StrongNameSignature", manifestDigest, " Id=\"StrongNameKeyInfo\"",
            $"<msrel:RelData xmlns:msrel=\"{RelatedDataNamespace}\">{license.OuterXml}</msrel:RelData>");
        AppendXml(assembly, signature);
    }

    /// <summary>
    /// Removes the signature and the publisher, if there are any.
    /// </summary>
    public static void RemoveSignature(XmlDocument manifest)
    {
        foreach (var element in manifest.DocumentElement!.ChildNodes.OfType<XmlElement>()
                     .Where(e => (e.LocalName, e.NamespaceURI) is ("Signature", SignedXml.XmlDsigNamespaceUrl) or ("publisherIdentity", AssemblyV2Namespace)).ToArray())
        {
            manifest.DocumentElement.RemoveChild(element);
        }
    }

    private static XmlDocument CreateLicense(XmlElement identity, byte[] manifestDigest)
    {
        var license = new XmlDocument { PreserveWhitespace = true };
        license.LoadXml(
            $"<r:license xmlns:r=\"{LicenseNamespace}\" xmlns:as=\"{AuthenticodeNamespace}\"><r:grant>" +
            $"<as:ManifestInformation Hash=\"{Convert.ToHexStringLower(manifestDigest.Reverse().ToArray())}\" Description=\"\" Url=\"\"><as:assemblyIdentity /></as:ManifestInformation>" +
            "<as:SignedBy /><as:AuthenticodePublisher><as:X509SubjectName></as:X509SubjectName></as:AuthenticodePublisher>" +
            "</r:grant><r:issuer></r:issuer></r:license>");
        var licensedIdentity = (XmlElement)license.GetElementsByTagName("assemblyIdentity", AuthenticodeNamespace)[0]!;
        foreach (XmlAttribute attribute in identity.Attributes)
        {
            licensedIdentity.SetAttribute(attribute.Name, attribute.Value);
        }

        return license;
    }

    private async Task SignLicenseAsync(XmlDocument license, CancellationToken cancellationToken)
    {
        license.GetElementsByTagName("X509SubjectName", AuthenticodeNamespace)[0]!.InnerText = certificate.Subject;
        var certificates = issuers.Where(issuer => !IsSelfSigned(issuer)).Prepend(certificate)
            .Select(c => $"<X509Certificate>{Convert.ToBase64String(c.RawData)}</X509Certificate>");
        var (signature, value) = CreateSignature("AuthenticodeSignature", ComputeDigest(license), "",
            $"<X509Data>{string.Concat(certificates)}</X509Data>");
        var issuer = (XmlElement)license.GetElementsByTagName("issuer", LicenseNamespace)[0]!;
        AppendXml(issuer, signature);
        if (TimestampServer != null)
        {
            var timestamp = await TimestampServer.TimestampAsync(value, HashAlgorithmName.SHA256, cancellationToken);
            var timestampElement = license.CreateElement("as", "Timestamp", AuthenticodeNamespace);
            timestampElement.InnerText = Convert.ToBase64String(timestamp.AttributeValue);
            issuer.LastChild!.AppendChild(license.CreateElement("Object", SignedXml.XmlDsigNamespaceUrl))!.AppendChild(timestampElement);
        }
    }

    /// <summary>
    /// Creates a signature and its value.
    /// </summary>
    private (string Xml, byte[] Value) CreateSignature(string id, byte[] digest, string keyInfoAttributes, string keyInfo)
    {
        var signedInfo =
            $"<CanonicalizationMethod Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" />" +
            $"<SignatureMethod Algorithm=\"{SignatureMethod}\" />" +
            "<Reference URI=\"\"><Transforms>" +
            $"<Transform Algorithm=\"{SignedXml.XmlDsigEnvelopedSignatureTransformUrl}\" />" +
            $"<Transform Algorithm=\"{SignedXml.XmlDsigExcC14NTransformUrl}\" /></Transforms>" +
            $"<DigestMethod Algorithm=\"{DigestMethod}\" />" +
            $"<DigestValue>{Convert.ToBase64String(digest)}</DigestValue></Reference>";
        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml($"<SignedInfo xmlns=\"{SignedXml.XmlDsigNamespaceUrl}\">{signedInfo}</SignedInfo>");
        var hash = ComputeDigest(document);
        var value = privateKey.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        using var publicKey = certificate.GetRSAPublicKey()!;
        if (!publicKey.VerifyHash(hash, value, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
        {
            throw new CryptographicException($"The private key does not belong to the certificate '{certificate.Subject}'");
        }

        var key = publicKey.ExportParameters(false);
        return (
            $"<Signature Id=\"{id}\" xmlns=\"{SignedXml.XmlDsigNamespaceUrl}\"><SignedInfo>{signedInfo}</SignedInfo>" +
            $"<SignatureValue>{Convert.ToBase64String(value)}</SignatureValue><KeyInfo{keyInfoAttributes}>" +
            $"<KeyValue><RSAKeyValue><Modulus>{Convert.ToBase64String(key.Modulus!)}</Modulus><Exponent>{Convert.ToBase64String(key.Exponent!)}</Exponent></RSAKeyValue></KeyValue>" +
            $"{keyInfo}</KeyInfo></Signature>", value);
    }

    /// <summary>
    /// Computes the digest of the canonical form of a document.
    /// </summary>
    private static byte[] ComputeDigest(XmlDocument document)
    {
        // The digest has to be the one of the saved file, which can have other nodes than the document in memory.
        var normalized = new XmlDocument { PreserveWhitespace = true };
        using (var reader = XmlReader.Create(new StringReader(document.OuterXml), ManifestFile.ReaderSettings))
        {
            normalized.Load(reader);
        }

        var canonicalization = new XmlDsigExcC14NTransform();
        canonicalization.LoadInput(normalized);
        return SHA256.HashData((Stream)canonicalization.GetOutput(typeof(Stream)));
    }

    private string GetIssuerKeyHash()
    {
        var issuer = IsSelfSigned(certificate) ? certificate : issuers.FirstOrDefault();
        return issuer != null
            ? StrongName.GetKeyHash(issuer)
            : throw new CryptographicException($"The issuer of the certificate '{certificate.Subject}' was not found");
    }

    private static bool IsSelfSigned(X509Certificate2 certificate) =>
        certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);

    private static void AppendXml(XmlElement parent, string xml)
    {
        var fragment = parent.OwnerDocument.CreateDocumentFragment();
        fragment.InnerXml = xml;
        parent.AppendChild(fragment);
    }
}
