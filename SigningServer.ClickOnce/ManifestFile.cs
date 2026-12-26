using System.IO;
using System.Xml;

namespace SigningServer.ClickOnce;

/// <summary>
/// Reads and writes manifests without changes to their white space, which is part of the signed content.
/// </summary>
internal static class ManifestFile
{
    public static readonly XmlReaderSettings ReaderSettings = new() { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null };

    /// <exception cref="InvalidDataException">The file is not an XML file.</exception>
    public static XmlDocument Load(string path)
    {
        var manifest = new XmlDocument { PreserveWhitespace = true };
        try
        {
            using var reader = XmlReader.Create(path, ReaderSettings);
            manifest.Load(reader);
        }
        catch (XmlException e)
        {
            throw new InvalidDataException("The file is not a ClickOnce manifest", e);
        }

        return manifest;
    }
}
