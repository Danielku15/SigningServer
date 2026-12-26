using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using NUnit.Framework;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// The recorded results of Windows, so that the tests can compare with them on all systems.
/// </summary>
internal static class WindowsBaseline
{
    public const string Refused = "refused";

    private const int StoredLength = 32;

    private static readonly Lazy<Dictionary<string, string>> Recorded = new(() =>
        JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(Path.Combine(TestContext.CurrentContext.TestDirectory, "Compatibility", "WindowsBaseline.json")))!);

    /// <summary>
    /// The file to write if the baseline should be recorded again, or null.
    /// </summary>
    public static string? UpdatePath => Environment.GetEnvironmentVariable("UPDATE_WINDOWS_BASELINE");

    public static string Get(string name) => Recorded.Value.TryGetValue(name, out var value)
        ? value
        : throw new KeyNotFoundException($"The baseline has no result for '{name}'. Record it on Windows (Docs/testing.md)");

    /// <summary>
    /// Gets the form in which a fingerprint is stored.
    /// </summary>
    public static string ToStored(string? fingerprint) => fingerprint == null ? Refused : Fingerprint.Hash(Encoding.UTF8.GetBytes(fingerprint))[..StoredLength];

    /// <summary>
    /// Adds or replaces results in the file.
    /// </summary>
    public static void Update(IEnumerable<KeyValuePair<string, string>> results)
    {
        var all = File.Exists(UpdatePath)
            ? JsonSerializer.Deserialize<SortedDictionary<string, string>>(File.ReadAllText(UpdatePath))!
            : [];
        var sorted = new SortedDictionary<string, string>(all, StringComparer.Ordinal);
        foreach (var (name, value) in results)
        {
            sorted[name] = value;
        }

        File.WriteAllText(UpdatePath!, JsonSerializer.Serialize(sorted, new JsonSerializerOptions { WriteIndented = true, NewLine = "\n" }) + "\n");
    }
}
