using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Xml.Linq;

namespace SigningServer.Authenticode.AppPackages;

/// <summary>
/// The packages in a bundle. The manifest of the bundle contains their positions and sizes.
/// </summary>
internal sealed class BundledPackages(PackageArchive bundle, XDocument manifest) : IDisposable
{
    private readonly List<(XElement Entry, PackageFile File)> _packages = [];
    private readonly List<Stream> _contents = [];

    /// <summary>
    /// Changes all packages. Packages which are stored next to the bundle are skipped.
    /// </summary>
    public async Task UpdateAsync(Func<Stream, Task> change)
    {
        var entries = manifest.Root!.GetChildren("Packages").SelectMany(p => p.GetChildren("Package")).Where(p => p.Attribute("Offset") != null);
        foreach (var entry in entries)
        {
            var name = entry.GetAttribute("FileName");
            var index = bundle.Files.ToList().FindIndex(f => Uri.UnescapeDataString(f.Name).Equals(name, StringComparison.OrdinalIgnoreCase));
            if (index < 0 || bundle.Files[index].Method != PackageFile.Stored)
            {
                throw new InvalidDataException($"The package '{name}' is missing in the bundle or is compressed");
            }

            var content = new FileStream(Path.GetTempFileName(), FileMode.Open, FileAccess.ReadWrite, FileShare.None, 81920, FileOptions.DeleteOnClose);
            _contents.Add(content);
            var file = bundle.Files[index];
            file.Data.Read(content.Write);
            await change(content);
            bundle.Remove(file.Name);
            _packages.Add((entry, bundle.InsertStored(index, file.Name, content)));
        }
    }

    /// <summary>
    /// Replaces the manifest and the block map after all packages were changed.
    /// </summary>
    public void UpdateManifest(string manifestName, BlockMap blockMap)
    {
        // The manifest has to be behind the packages, because its size must not change their positions.
        bundle.Remove(manifestName);
        bundle.Remove(BlockMap.FileName);
        foreach (var (entry, file) in _packages)
        {
            entry.SetAttributeValue("Offset", bundle.GetDataOffset(file));
            entry.SetAttributeValue("Size", file.Length);
        }

        var content = PackageXml.Encode(manifest);
        var manifestFile = bundle.InsertStored(bundle.Files.Count, manifestName, new MemoryStream(content));
        blockMap.Update(manifestFile, content);
        bundle.Add(BlockMap.FileName, blockMap.Encode());
    }

    public void Dispose()
    {
        foreach (var content in _contents)
        {
            content.Dispose();
        }
    }
}
