using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace SigningServer.Android.Jar;

/// <summary>
/// The content of a manifest (<c>META-INF/MANIFEST.MF</c>) or signature file (<c>META-INF/*.SF</c>).
/// </summary>
/// <remarks>https://docs.oracle.com/en/java/javase/21/docs/specs/jar/jar.html#jar-manifest</remarks>
internal sealed class JarManifest
{
    private const int MaxLineLength = 70;

    public JarManifestSection Main { get; } = new();

    /// <summary>The sections of the individual files and packages by their name.</summary>
    public Dictionary<string, JarManifestSection> Sections { get; } = new(StringComparer.Ordinal);

    /// <exception cref="InvalidDataException">The data is not a valid manifest.</exception>
    public static JarManifest Parse(byte[] data)
    {
        var manifest = new JarManifest();
        var lines = ReadLogicalLines(data);
        var index = 0;
        for (; index < lines.Count && lines[index].Length > 0; index++)
        {
            var (name, value) = ParseAttribute(lines[index]);
            manifest.Main.Set(name, value);
        }

        JarManifestSection? section = null;
        for (; index < lines.Count; index++)
        {
            if (lines[index].Length == 0)
            {
                section = null;
                continue;
            }

            var (name, value) = ParseAttribute(lines[index]);
            if (section != null)
            {
                section.Set(name, value);
            }
            else if (!name.Equals("Name", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Malformed JAR manifest: section without name");
            }
            else if (!manifest.Sections.TryGetValue(value, out section))
            {
                section = new JarManifestSection();
                manifest.Sections.Add(value, section);
            }
        }

        return manifest;
    }

    /// <summary>
    /// Encodes the main section including the terminating empty line.
    /// </summary>
    /// <param name="versionAttribute">The attribute which has to be the first one.</param>
    public byte[] EncodeMain(string versionAttribute)
    {
        using var output = new MemoryStream();
        WriteAttribute(output, versionAttribute, Main[versionAttribute] ?? "1.0");
        foreach (var (name, value) in Main.Attributes)
        {
            if (!name.Equals(versionAttribute, StringComparison.OrdinalIgnoreCase))
            {
                WriteAttribute(output, name, value);
            }
        }

        output.Write("\r\n"u8);
        return output.ToArray();
    }

    /// <summary>
    /// Encodes an individual section including the terminating empty line.
    /// </summary>
    public static byte[] EncodeSection(string sectionName, JarManifestSection section)
    {
        using var output = new MemoryStream();
        WriteAttribute(output, "Name", sectionName);
        foreach (var (name, value) in section.Attributes)
        {
            WriteAttribute(output, name, value);
        }

        output.Write("\r\n"u8);
        return output.ToArray();
    }

    private static void WriteAttribute(Stream output, string name, string value)
    {
        ReadOnlySpan<byte> line = Encoding.UTF8.GetBytes($"{name}: {value}");
        var chunk = int.Min(line.Length, MaxLineLength);
        output.Write(line[..chunk]);
        for (line = line[chunk..]; line.Length > 0; line = line[chunk..])
        {
            chunk = int.Min(line.Length, MaxLineLength - 1);
            output.Write("\r\n "u8);
            output.Write(line[..chunk]);
        }

        output.Write("\r\n"u8);
    }

    private static (string Name, string Value) ParseAttribute(byte[] line)
    {
        var text = Encoding.UTF8.GetString(line);
        var separator = text.IndexOf(": ", StringComparison.Ordinal);
        return separator > 0
            ? (text[..separator], text[(separator + 2)..])
            : throw new InvalidDataException($"Malformed JAR manifest: invalid line '{text}'");
    }

    /// <summary>
    /// Splits the data into lines and joins continuation lines. The joining needs to happen on bytes as
    /// lines can be split within a multi-byte character.
    /// </summary>
    private static List<byte[]> ReadLogicalLines(byte[] data)
    {
        var lines = new List<byte[]>();
        for (var start = 0; start < data.Length;)
        {
            var length = data.AsSpan(start).IndexOfAny((byte)'\r', (byte)'\n');
            var end = length < 0 ? data.Length : start + length;
            var line = data[start..end];
            start = end + (end + 1 < data.Length && data[end] == '\r' && data[end + 1] == '\n' ? 2 : 1);

            if (line.Length > 0 && line[0] == ' ')
            {
                if (lines.Count == 0 || lines[^1].Length == 0)
                {
                    throw new InvalidDataException("Malformed JAR manifest: misplaced continuation line");
                }

                lines[^1] = [..lines[^1], ..line.AsSpan(1)];
            }
            else
            {
                lines.Add(line);
            }
        }

        return lines;
    }
}

/// <summary>
/// An ordered list of attributes with case-insensitive names.
/// </summary>
internal sealed class JarManifestSection
{
    private readonly List<KeyValuePair<string, string>> _attributes = [];

    public IReadOnlyList<KeyValuePair<string, string>> Attributes => _attributes;

    public string? this[string name] =>
        _attributes.Where(a => IsNamed(a, name)).Select(a => a.Value).FirstOrDefault();

    public void Set(string name, string value)
    {
        var attribute = new KeyValuePair<string, string>(name, value);
        var index = _attributes.FindIndex(a => IsNamed(a, name));
        if (index < 0)
        {
            _attributes.Add(attribute);
        }
        else
        {
            _attributes[index] = attribute;
        }
    }

    public void RemoveAll(Predicate<string> match) => _attributes.RemoveAll(a => match(a.Key));

    public void SortByName() => _attributes.Sort((a, b) => string.CompareOrdinal(a.Key, b.Key));

    private static bool IsNamed(KeyValuePair<string, string> attribute, string name) =>
        attribute.Key.Equals(name, StringComparison.OrdinalIgnoreCase);
}
