using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// Signs ClickOnce manifests with the build tasks of the .NET Framework, which is part of Windows.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WindowsManifestSigner
{
    private const int TimeoutInMilliseconds = 120_000;

    private const string Script = """
        param([string]$Directory)
        $ErrorActionPreference = 'Stop'
        Add-Type -AssemblyName 'Microsoft.Build.Tasks.v4.0, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a'
        foreach ($line in Get-Content "$Directory\cases.txt" -Encoding UTF8) {
            $file, $certificate, $timestampServer = $line.Split('|')
            $signer = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$Directory\$certificate.pfx", '', 'Exportable'
            $address = if ($timestampServer) { [Uri]$timestampServer } else { $null }
            [Microsoft.Build.Tasks.Deployment.ManifestUtilities.SecurityUtilities]::SignFile($signer, $address, "$Directory\$file")
        }
        """;

    /// <summary>
    /// Signs all manifests with one process, because it takes some time to start.
    /// </summary>
    public static Dictionary<string, string> Sign(IReadOnlyList<ManifestCase> cases, string directory, string timestampServer)
    {
        foreach (var certificate in cases.Select(c => c.Certificate.Name).Distinct())
        {
            File.WriteAllBytes(Path.Combine(directory, certificate + ".pfx"), CompatibilityCertificate.LoadWithPrivateKey(certificate).Export(X509ContentType.Pfx, ""));
        }

        var files = cases.Select((c, i) => (Case: c, File: $"{i}.{c.Extension}")).ToArray();
        foreach (var (manifestCase, file) in files)
        {
            File.WriteAllText(Path.Combine(directory, file), manifestCase.Create(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        }

        File.WriteAllLines(Path.Combine(directory, "cases.txt"), files.Select(f => $"{f.File}|{f.Case.Certificate.Name}|{(f.Case.HasTimestamp ? timestampServer : "")}"));
        var script = Path.Combine(directory, "sign.ps1");
        File.WriteAllText(script, Script);
        using var process = Process.Start(new ProcessStartInfo("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-Directory", directory])
        {
            RedirectStandardError = true, RedirectStandardOutput = true
        })!;
        var error = process.StandardError.ReadToEndAsync();
        var output = process.StandardOutput.ReadToEndAsync();
        if (!process.WaitForExit(TimeoutInMilliseconds))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("Windows did not sign the manifests in time");
        }

        return process.ExitCode == 0
            ? files.ToDictionary(f => f.Case.Name, f => File.ReadAllText(Path.Combine(directory, f.File)))
            : throw new InvalidOperationException($"Windows could not sign the manifests: {error.Result}{output.Result}");
    }
}
