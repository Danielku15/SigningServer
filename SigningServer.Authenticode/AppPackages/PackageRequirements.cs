using System.IO;
using System.Linq;
using System.Xml.Linq;
using SigningServer.Authenticode.Signatures;

namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// The conditions under which Windows accepts the signature of a package.
/// </summary>
internal static class PackageRequirements
{
    /// <exception cref="InvalidDataException">
    /// The package has another publisher than the certificate or was created with another hash algorithm.
    /// </exception>
    public static void Ensure(XDocument manifest, BlockMap blockMap, AuthenticodeSigner signer)
    {
        var publisher = manifest.Root!.GetChildren("Identity").FirstOrDefault()?.GetAttribute("Publisher");
        if (publisher != signer.Certificate.Subject)
        {
            throw new InvalidDataException(
                $"The publisher of the package is '{publisher}', but it has to be the subject of the certificate '{signer.Certificate.Subject}'");
        }

        if (blockMap.HashAlgorithm != signer.HashAlgorithm)
        {
            throw new InvalidDataException(
                $"The package was created with {blockMap.HashAlgorithm} and cannot be signed with {signer.HashAlgorithm}");
        }
    }
}
