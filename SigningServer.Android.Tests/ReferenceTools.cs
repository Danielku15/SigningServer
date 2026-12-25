using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using NUnit.Framework;

namespace SigningServer.Android.Tests;

/// <summary>
/// Runs the official JDK and Android SDK tools which define the expected behavior.
/// Tests are ignored on machines without the tools, but fail on CI so that the comparison can't get lost silently.
/// </summary>
internal static class ReferenceTools
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(90);

    private static readonly Lazy<string?> JavaBin = new(FindJavaBin);
    private static readonly Lazy<string?> ApkSignerJar = new(FindApkSignerJar);

    public static (int ExitCode, string Output) JarSigner(params string[] arguments) =>
        Run(JdkTool("jarsigner"), ["-J-Duser.language=en", ..arguments]);

    public static (int ExitCode, string Output) KeyTool(params string[] arguments) =>
        Run(JdkTool("keytool"), ["-J-Duser.language=en", ..arguments]);

    public static (int ExitCode, string Output) ApkSigner(params string[] arguments) =>
        Run(JdkTool("java"), ["-jar", Require(ApkSignerJar.Value, "Android SDK build-tools (ANDROID_HOME)"), ..arguments]);

    public static string JarList(string path) => Run(JdkTool("jar"), ["-tf", path]).Output;

    private static string JdkTool(string name) =>
        Path.Combine(Require(JavaBin.Value, "JDK (JAVA_HOME or PATH)"), Executable(name));

    private static string Executable(string name) => OperatingSystem.IsWindows() ? name + ".exe" : name;

    private static string Require(string? path, string description)
    {
        if (path != null)
        {
            return path;
        }

        if (string.Equals(Environment.GetEnvironmentVariable("CI"), "true", StringComparison.OrdinalIgnoreCase))
        {
            Assert.Fail($"Required reference tool not found: {description}");
        }

        Assert.Ignore($"Reference tool not found: {description}");
        throw new InvalidOperationException();
    }

    private static string? FindJavaBin()
    {
        var candidates = new List<string>();
        if (Environment.GetEnvironmentVariable("JAVA_HOME") is { Length: > 0 } javaHome)
        {
            candidates.Add(Path.Combine(javaHome, "bin"));
        }

        candidates.AddRange((Environment.GetEnvironmentVariable("PATH") ?? "")
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries));
        return candidates.FirstOrDefault(d => File.Exists(Path.Combine(d, Executable("jarsigner"))));
    }

    private static string? FindApkSignerJar()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var sdks = new[]
        {
            Environment.GetEnvironmentVariable("ANDROID_HOME"),
            Environment.GetEnvironmentVariable("ANDROID_SDK_ROOT"),
            Path.Combine(home, "Android", "Sdk"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Android", "Sdk")
        };
        return sdks
            .Where(s => !string.IsNullOrEmpty(s))
            .Select(s => Path.Combine(s!, "build-tools"))
            .Where(Directory.Exists)
            .SelectMany(Directory.GetDirectories)
            .Where(d => Version.TryParse(Path.GetFileName(d), out _))
            .OrderByDescending(d => Version.Parse(Path.GetFileName(d)))
            .Select(d => Path.Combine(d, "lib", "apksigner.jar"))
            .FirstOrDefault(File.Exists);
    }

    private static (int ExitCode, string Output) Run(string fileName, string[] arguments)
    {
        var startInfo = new ProcessStartInfo(fileName) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = Process.Start(startInfo)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(Timeout))
        {
            process.Kill(true);
            Assert.Fail($"{Path.GetFileName(fileName)} did not finish within {Timeout.TotalSeconds}s");
        }

        return (process.ExitCode, output.GetAwaiter().GetResult() + error.GetAwaiter().GetResult());
    }
}
