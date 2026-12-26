# Tests

`dotnet test SigningServer.sln` runs all tests on Windows, Linux and macOS. They need no internet: timestamps come from a server which the tests start on this computer.

| Project | Content |
|---|---|
| `SigningServer.Authenticode.Tests` | The rules of the [formats](authenticode/README.md) one by one, and the compatibility with Windows (below) |
| `SigningServer.Tests` | Signing tools with real files, the server and both clients |
| `SigningServer.Android.*.Tests` | Android signing |
| `SigningServer.Testing` | No tests. Shared by the others: the timestamp server and the signing functions of Windows |

## Compatibility with Windows

`SigningServer.Authenticode.Tests/Compatibility` signs the same files with SigningServer and with Windows. The results have to be the same.

| Test | Systems | Compares |
|---|---|---|
| `WindowsCompatibilityTest` | Windows | SigningServer with `SignerSignEx3` and the timestamp functions of `mssign32.dll`, and for ClickOnce with the build tasks of the .NET Framework. `WinVerifyTrust` has to accept every file |
| `BaselineTest` | all | SigningServer with `WindowsBaseline.json`, the recorded results of Windows |

The Windows tests also check that the recorded results are still right. So a test on Linux or macOS fails if SigningServer changes, and a test on Windows fails if SigningServer or Windows changes.

### The matrix

| Part | Cases |
|---|---|
| Algorithms: `exe`, `cat`, `cab`, `msi`, `ps1`, `msix`, `msixbundle`, `emsix`, `emsixbundle` | each with SHA-1, SHA-256, SHA-384, SHA-512 (packages without SHA-1, bundles only SHA-256; MD5 for `exe`) × RSA 2048, RSA 4096, self-signed, ECDSA P-256, P-384, P-521 × with and without timestamp |
| Further extensions | `dll`, `sys`, `arx`, `psm1`, `appx`, `appxbundle`, `eappx`, `eappxbundle` |
| Variants of each format | 32 and 64 bit, overlays, gaps; reserved areas, cabinet sets; sector sizes, nested storages, order of names; encodings and line breaks; packages with and without executables; files which are signed already |
| Refused files | other publisher or hash algorithm, damaged and incomplete files |
| Changed files | single changed bytes and appended data: is the file still signed? |
| ClickOnce | `application` and `exe.manifest` × RSA certificates × with and without timestamp, special characters, line breaks |
| Signatures of the other | SigningServer replaces the ones of Windows and the other way round; removing signatures; complete tool with the certificate stores |

The cases are in `SigningCases.cs`, `ManifestCases.cs` and `ChangedFiles.cs`.

### What "the same" means

`Fingerprint.cs` describes a signed file. For `exe`, `cat`, `cab` and `ps1` this is the complete file. For the other formats it leaves out what cannot be the same: the places of streams in `msi` files, compressed data, and the time in new catalogs.

This only works because nothing is random: the certificates are fixed (`Certificates`), ECDSA uses RFC 6979, the timestamp server always answers with the same time and serial number, and its requests have no nonce, as those of Windows.

### Known differences

A case with a `Deviation` has another result than Windows on purpose and names the reason. The tests fail if such a difference disappears.

### Recording the results of Windows again

Necessary for new cases, or if Windows changed and the change is right:

```powershell
$env:UPDATE_WINDOWS_BASELINE = "$PWD\SigningServer.Authenticode.Tests\Compatibility\WindowsBaseline.json"
dotnet test SigningServer.Authenticode.Tests --filter "FullyQualifiedName~WindowsCompatibilityTest"
Remove-Item Env:UPDATE_WINDOWS_BASELINE
```

Results are only recorded from Windows, never from SigningServer. Results of removed cases have to be deleted by hand.
If a comparison fails, both files are in the folder `Differences` of the output directory. The build uploads them.

### Test files

The packages in `TestFiles` were created with `makeappx pack`, `bundle` and `encrypt /kt` (10.0.28000.3231) and contain `Unsigned.exe` of this repository. The encrypted ones with SHA-384 and SHA-512 come from `IAppxEncryptionFactory3`,
because `makeappx encrypt` only creates SHA-256. The files `Signed.*` were signed with `signtool` and `SelfSigned.pem`. The private keys in `Certificates` are public and trusted nowhere.

## Public timestamp servers

These tests need the internet and only run on request. They are also the only ones for NuGet packages with timestamps, because NuGet does not accept a server which the system does not trust.

```
dotnet test SigningServer.Tests --filter "TestCategory=PublicTimestampServer"
```

## Builds

- `build.yml` runs all tests on Windows Server 2022 and 2025, Ubuntu and macOS.
- `compatibility.yml` runs every week, because updates of Windows or of timestamp servers can break something without any change here.

Some Linux distributions, for example Fedora, forbid signatures with SHA-1. These tests are skipped there; `OPENSSL_ENABLE_SHA1_SIGNATURES=1` runs them.
