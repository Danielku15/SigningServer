using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// Reads and writes the XML files of packages.
/// </summary>
internal static class PackageXml
{
    /// <exception cref="InvalidDataException">The file is missing or is not valid XML.</exception>
    public static XDocument Load(PackageArchive package, string name)
    {
        var file = package.Find(name) ?? throw new InvalidDataException($"The file '{name}' is missing in the package");
        using var content = file.Open();
        return Parse(content, name);
    }

    /// <exception cref="InvalidDataException">The content is not valid XML.</exception>
    public static XDocument Parse(Stream content, string name)
    {
        try
        {
            using var reader = XmlReader.Create(content);
            return XDocument.Load(reader, LoadOptions.PreserveWhitespace);
        }
        catch (XmlException e)
        {
            throw new InvalidDataException($"The file '{name}' in the package is damaged", e);
        }
    }

    public static byte[] Encode(XDocument document)
    {
        using var stream = new MemoryStream();
        using (var writer = XmlWriter.Create(stream, new XmlWriterSettings { Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false) }))
        {
            document.Save(writer);
        }

        return stream.ToArray();
    }

    /// <summary>
    /// Gets the child elements with the name in the namespace of the element.
    /// </summary>
    public static XElement[] GetChildren(this XElement element, string name) =>
        element.Elements(element.Name.Namespace + name).ToArray();

    public static string GetAttribute(this XElement element, string name) =>
        element.Attribute(name)?.Value ??
        throw new InvalidDataException($"The attribute '{name}' of the element '{element.Name.LocalName}' is missing in the package");

    public static long GetNumber(this XElement element, string name) => long.TryParse(element.GetAttribute(name), out var value)
        ? value
        : throw new InvalidDataException($"The attribute '{name}' of the element '{element.Name.LocalName}' is not a number");
}
