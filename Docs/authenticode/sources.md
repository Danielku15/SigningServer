# Where the knowledge in the code comes from

Every format rule in `SigningServer.Authenticode` and `SigningServer.ClickOnce`, and a public source for it. Purpose: show that nothing in the code depends on confidential information.

- **M**: Microsoft document, SDK header or openly licensed Microsoft/.NET code, or a standard (RFC, ITU, ECMA, W3C, PKWARE)
- **P**: not documented by Microsoft, but publicly known: visible in any file signed with Microsoft's tools and published by independent projects
- **T**: own test on Windows with Microsoft's public tools

This is a statement about the *knowledge*, not about how the code was developed: the original DLLs were analysed as well.
Links are pinned. This table is the index; the full description of each rule with all its sources is in the specification:
[signature](signature.md), [timestamp](timestamp.md), [pe](pe.md), [catalog](catalog.md), [cabinet](cabinet.md), [installer](installer.md), [powershell](powershell.md), [app-package](app-package.md), [clickonce](clickonce.md).

Pinned bases: **ARC** `github.com/dotnet/arcade/blob/1b0bf138e804a844e1bfb062f8ea6f52106845d7/src/` (MIT) ·
**FCS** `github.com/Genbox/FastCodeSign/blob/c2e4aacb35ef0f53c64b4cd82b88a2d4dd937d82/Src/` (MIT) ·
**MSIX** `github.com/microsoft/msix-packaging/blob/88dc8424618fd4ab5a3362c2ff94b2c303d01dc1/src/` (MIT, Microsoft) ·
**RELIC** `github.com/sassoftware/relic/blob/265decd3719d90d693665b63c13deeaec88016c7/lib/` (Apache-2.0) ·
**WINE** `github.com/wine-mirror/wine/blob/4b6832c74120862389b8a273a68a00efd1fbc288/dlls/` (LGPL, forbids disassembly) ·
**AUTHPE** [Windows Authenticode PE Signature Format](http://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx)

## Signature and timestamps

| Code | Rule | Class | Source |
|---|---|---|---|
| `AuthenticodeSigner` | SignedData version 1, one signer, issuer and serial, contentType and messageDigest | M | AUTHPE; RFC 2315 7, 9; RFC 2985 5.3 |
| same | Digest covers the content without tag and length | M | RFC 2315 9.3 |
| same | Certificates and attributes in DER SET OF order; attributes signed as `SET OF` | M | X.690 11.6; RFC 2315 9.3 |
| same | SpcSpOpusInfo and SpcStatementType can be left out | T | own test |
| same | RSA PKCS#1 with rsaEncryption; ECDSA as DER | M | AUTHPE; RFC 5753, dotnet/runtime `CmsSignature.ECDsa.cs` |
| same | id-ecPublicKey with NULL | P, T | FCS `FastCodeSign/Internal/WinPe/AuthenticodeCms.cs#L250`; own test |
| same | Expired certificates are refused | M, T | AUTHPE, Certificate Processing; own test |
| `CertificateChain` | Intermediate certificates are needed, the root is allowed | M, T | AUTHPE; own test |
| `SpcIndirectDataContent` | Structure; `value` without the tag printed in AUTHPE | M | AUTHPE; ARC `Microsoft.DotNet.Build.Tasks.FileCatalog/CatalogMemberEncoder.cs` (`WriteSpcIndirectDataAttribute`) |
| `Rfc3161TimestampServer` | Request, answer checks, attribute 1.3.6.1.4.1.311.3.3.1 | M | RFC 3161; `wincrypt.h` `szOID_RFC3161_counterSign` |
| `AuthenticodeTimestampServer` | Request, base64, PKCS#9 countersignature | M | [Time Stamping Authenticode Signatures](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures); RFC 2985 |

## PE images

| Code | Rule | Class | Source |
|---|---|---|---|
| `PortableExecutableLayout` | Position of checksum, directory entry and section table | M | [PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) |
| same | Incomplete sections and data behind the certificate table are refused | T | own test |
| `PortableExecutableFormat.ComputeDigest` | Skips checksum, directory entry and certificate table; padding to 8 is digested | M | AUTHPE; PE Format, appendix A |
| same | Everything else is digested, also between and after the sections | M, T | microsoft/secureboot_objects `authenticode_transplant.py`; own test |
| `CreateCertificateTable`, `RemoveSignature` | WIN_CERTIFICATE, alignment, table at the end | M | PE Format; `WinTrust.h` |
| `ReadSignature` | Only the first entry counts | T | own test |
| `ComputeChecksum` | 16 bit sum plus length | M | dotnet/runtime `PEBuilder.cs` `CalculateChecksum` |
| `ImageData` | SpcPeImageData, `file` as `[0] EXPLICIT` | M, P | AUTHPE (structure, flag bits); WINE `wintrust/tests/asn.c#L310` (tag) |

## Catalogs

| Code | Rule | Class | Source |
|---|---|---|---|
| `CatalogFormat` | Catalog = SignedData over a CTL; the CTL is kept | M | [MS-CAESO] CertificateTrustList; RFC 2315 |
| `EncodeUnsigned` | Unsigned form without algorithms, certificates and signers | M | ARC `Microsoft.DotNet.Build.Tasks.FileCatalog/` |

## Cabinets

| Code | Rule | Class | Source |
|---|---|---|---|
| `CabinetHeader` | Header, reserve, names, positions in header and folder entries | M | [[MS-CAB]](https://download.microsoft.com/download/4/d/a/4da14f27-b4ef-4170-a6e6-5b1ef85b1baa/%5Bms-cab%5D.pdf) 2.1, 2.2 |
| same | Constant 0x00100000, offset, size; message behind the cabinet | M | ARC `Microsoft.DotNet.SignCheckLibrary/Verification/CabSecurityInfoProvider.cs#L75-L87` |
| `ReadReserve`, `WithSpaceForSignature` | Lengths of both parts, 20 byte block, other data kept | P, T | [ebourg, test with signtool](https://github.com/ebourg/jsign/issues/172#issuecomment-1703802148); own test |
| `EnsurePartsAreContiguous` | Cabinets with gaps are refused | T | own test |
| `AppendTo` | Digest without `reserved1` and the reference, with `iCabinet` | P, T | FCS `FastCodeSign/Handlers/CabFormatHandler.cs#L47`; own test |
| `EncodeEnhancedHash` | Type 2.1.28 with moniker | P, T | FCS same file `#L95`; visible in every signed cabinet; class id in AUTHPE |
| same | 2.5.1 = digest of `cbCabinet` | P, T | FCS same file `#L95`; name in `WinTrust.h`; own test |

## Installer packages

| Code | Rule | Class | Source |
|---|---|---|---|
| `CompoundFiles/*` | Reading and writing compound files | M | [[MS-CFB]](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/53989ce4-7b05-4f8d-829b-d08d6148375b) |
| `CompoundFileWriter` | The last sector must not be a chain of its own; the file ends with its last sector | T | own test |
| `InstallerFormat.SignatureStream` | Stream `\5DigitalSignature` holds the bare PKCS#7 | M | ARC `Microsoft.DotNet.SignCheckLibrary/Verification/OleStorageSecurityInfoProvider.cs` |
| `Read` | Class ids of installer packages | M, T | [Heath Stewart, Microsoft](https://devblogs.microsoft.com/setup/identifying-windows-installer-file-types/); own test |
| `GetSortedChildren` | Order of the UTF-16LE name bytes | P, T | [Lureau 2013, found by testing](https://github.com/mtrojnar/osslsigncode/commit/a1abd3f11f45eab2bef70987d726978814bf9292); RELIC `authenticode/msiverify.go#L234`; own test |
| `ComputeContentDigest` | Class id of every storage after its content | P, T | [ebourg 2023, found by testing](https://github.com/ebourg/jsign/issues/149#issuecomment-1574906757); own test |
| same | `MsiDigitalSignatureEx` is digested at its sorted place | P, T | [osslsigncode PR 508](https://github.com/mtrojnar/osslsigncode/pull/508), checked with a file signed by Microsoft; own test |
| `ComputePropertiesDigest` | `MsiDigitalSignatureEx` over names, sizes, class ids, state bits, times | P, T | RELIC `authenticode/msiverify.go#L209`; own test |
| `SpcSipInfo` | SEQUENCE of version, GUID, five zeros | M | MSIX `msix/PAL/Crypto/OpenSSL/SignatureCreator.cpp#L193-L205` |
| `FormatId`, version 2 | Values for installer packages | M, P | GUID: microsoft/MSIX-Toolkit `wintrust.dll.ini`; version: visible in packages signed by signtool, FCS `FastCodeSign/Handlers/MsiFormatHandler.cs#L19` |
| `EnsureStoragesAreNotEmpty` | Such packages cannot be signed | T | own test |

## PowerShell

| Code | Rule | Class | Source |
|---|---|---|---|
| `PowerShellEncoding` | BOM, first 32 bytes, code page; invalid UTF-8 rejected | M | [KB 5135999](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/11/powershell-sip-canonical-repair) |
| `PowerShellFormat.BeginMarker`, `EndMarker` | Markers and `#` lines | M | PowerShell Language Specification 2.2.1 (MicrosoftDocs/PowerShell-Docs) |
| `EncodeSignatureBlock` | 64 characters per line, CR LF | P, T | visible in every signed script; own test |
| `ReadSigned` | Blocks with other line breaks are not recognized by Windows | T | own test |
| `ComputeDigest` | Digest of the UTF-16LE text without the CR LF before the block | P, T | RELIC `authenticode/powershell.go`; own test |
| `FormatId`, version 0x10000 | Values for scripts | M, P | GUID: PowerShell/PowerShell `Authenticode.cs#L480`; version: visible in every signed script |

## App packages

| Code | Rule | Class | Source |
|---|---|---|---|
| `AppPackageFormat.ComputeDigests` | APPX, AXPC, AXCD, AXCT, AXBM, AXCI: order and content | M | MSIX `msix/PAL/Crypto/OpenSSL/SignatureCreator.cpp#L163-L183`, `msix/pack/Signing.cpp#L146-L209` |
| `SignatureHeader` | PKCX | M | MSIX `inc/internal/AppxSignature.hpp` |
| `PackageFormatId`, `Version` | Values for packages | M | MSIX `SignatureCreator.cpp#L193-L205` |
| `BundleFormatId` | Value for bundles | P, T | visible in every signed bundle, for example in the test data of MSIX; own test |
| `PackageArchive`, `PackageFile` | Zip records, ZIP64 | M, T | PKWARE APPNOTE; MSIX `msix/common/ZipObject.cpp#L634-L660`; own test |
| `AddContentType` | Content types of signature and catalog | M | MSIX `msix/pack/ContentType.cpp#L131-L132` |
| `PackageRequirements`, `BlockMap` | Publisher = subject; hash algorithm and content as in the block map | M | [Sign an app package using SignTool](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool), [How to sign an app package](https://learn.microsoft.com/en-us/windows/win32/appxpkg/how-to-sign-a-package-using-signtool) |
| `BundledPackages` | Positions and sizes in the manifest; all packages are signed | M, T | MSIX `msix/unpack/AppxPackageObject.cpp`; own test |
| `CreateCatalogAsync` | Catalog of version 2, SHA-256, `OSAttr` 2:6.2 | M | [microsoft/winappCli](https://github.com/microsoft/winappCli/blob/6a0d8fa79f3078ba94ca1ad174d3cb62902508ad/src/winapp-CLI/WinApp.Cli/Services/CodeIntegrityCatalogService.cs#L22-L26) |
| `CatalogBuilder` | One SHA-1 and one SHA-256 member per file, sorted by bytes, only the latter with indirect data | M | ARC `Microsoft.DotNet.Build.Tasks.FileCatalog/CatalogBuilder.cs#L112-L131`, `CatalogMemberEncoder.cs` |
| same | Member info `80 00` and flags `03 02 05 A0` for PE | P, M | published MakeCat catalog `wineyes.cat` in ebourg/jsign with its definition file; flag bits in AUTHPE |
| same | Name, flags 0x10010001, UTF-16 value with NUL | M, P | [MakeCat](https://learn.microsoft.com/en-us/windows/win32/seccrypto/makecat) (flags); WINE `wintrust/tests/asn.c#L892` (encoding) |
| `EncryptedPackage` | Header, footer, padding, places of catalog and signature | T | own test |
| `EncryptedPackage.EnsureContentIsUnchanged` | Block hashes belong to the encrypted data | T | own test |
| `EncryptedAppPackageFormat.ComputeDigests` | EAPX, AXEH, AXEF, AXEB, AXPC, AXBM, AXCI: order and content | T | own test |
| `EncryptedAppPackageFormat`, `PackageFormatId`, `BundleFormatId`, `Version` | Values for encrypted packages and bundles | T | visible in every file signed by `signtool`; own test |
| `EncryptedAppPackageFormat.SignAsync` | Existing catalogs are signed, all packages of a bundle are signed | T | own test |

The format of encrypted packages is not documented publicly. Its rules were found by experiments only.

## ClickOnce

| Code | Rule | Class | Source |
|---|---|---|---|
| `ManifestSigner` | Both signatures, license, reversed digest | M | [MS-OSCO] 2.3, 2.4; dotnet/msbuild `src/Tasks/ManifestUtil/mansign2.cs` |
| `StrongName.GetPublicKeyToken` | Last 8 bytes of SHA-1, reversed | M | ECMA-335 II.6.3; [MS-OSCO] 2.5.2.1 |
| `StrongName.GetKeyHash` | SHA-1 of the public key bits | M | [MS-OSCO] 2.1.2.3.6; recomputed from its example in 3 |

No rule in the code is known only from the DLLs.
