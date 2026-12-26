# App packages and bundles (appx, msix, appxbundle, msixbundle)

**Status: complete.** Open gap: G92. All others are filled.

The digest ranges, the content of the code integrity catalog and everything about encrypted packages rest on class EXP: a recomputation over signed packages that Microsoft published, and own experiments. No Microsoft document describes them.

## Scope

Signing `.appx` and `.msix` packages and `.appxbundle` and `.msixbundle` bundles and their encrypted forms, reading and removing their signature. The section "Encrypted packages" describes what differs for the latter. Creating packages from a folder is out of scope, but a signer has to write some zip records.
Catalogs are specified in [catalog.md](catalog.md), PE digests in [pe.md](pe.md), the PKCS#7 `SignedData`, certificates and algorithms in [signature.md](signature.md), timestamps in [timestamp.md](timestamp.md).

*Derived* marks a statement that follows by logic from the statements named with it. *Choice* marks a decision of this project; it is not a claim about Windows.

## Sources

All opened on 2026-12-25. Code links are pinned to the commit in the table.

| Key | Class | Source | Version, licence |
|---|---|---|---|
| [MSIX] | S2 | [microsoft/msix-packaging](https://github.com/microsoft/msix-packaging/tree/25a65f5c1690930813bcc10cdf1d59fa865f2bb1) | commit 25a65f5c, MIT. Reads, validates and writes packages. Does not sign, and does not check AXPC and AXCD |
| [APPNOTE] | S2 | [.ZIP File Format Specification](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT), PKWARE | 6.3.11, 2026-11-06, copyrighted. Facts only |
| [SIGNAPP] | S1 | [Sign an app package using SignTool](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool) | opened version |
| [SIGNOV] | S1 | [Sign an MSIX package](https://learn.microsoft.com/en-us/windows/msix/package/signing-package-overview) | opened version |
| [HOWSIGN] | S1 | [How to sign an app package using SignTool](https://learn.microsoft.com/en-us/windows/win32/appxpkg/how-to-sign-a-package-using-signtool) | opened version |
| [PROGSIGN] | S1 | [How to programmatically sign an app package](https://learn.microsoft.com/en-us/windows/win32/appxpkg/how-to-programmatically-sign-a-package) | opened version |
| [TROUBLE] | S1 | [Troubleshooting packaging, deployment, and query of Windows apps](https://learn.microsoft.com/en-us/windows/win32/appxpkg/troubleshooting) | opened version |
| [BLOCKMAP] | S1 | Block map schema: [BlockMap](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-blockmap), [File](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-file), [Block](https://learn.microsoft.com/en-us/uwp/schemas/blockmapschema/element-block) | opened version |
| [IDENTITY] | S1 | [Identity element](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-identity) | opened version |
| [PKGID] | S1 | [Package identity overview](https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/package-identity-overview) | opened version |
| [BUNDLE] | S1 | [Bundle manifest, Package element](https://learn.microsoft.com/en-us/uwp/schemas/bundlemanifestschema/element-package) | 2023-03-21 |
| [UNSIGNED] | S1 | [Create an unsigned MSIX package](https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package) | opened version |
| [MAKEAPPX] | S1 | [Create an app package with MakeAppx](https://learn.microsoft.com/en-us/windows/msix/package/create-app-package-with-makeappx-tool) | opened version |
| [FOOTPRINT] | S3 | [Footprint vs Payload files](https://devblogs.microsoft.com/insidemsix/msix-footprint-vs-payload-files/), Inside MSIX, Microsoft blog | opened version |
| [ENCAPI] | S1 | [IAppxEncryptionFactory](https://learn.microsoft.com/en-us/windows/win32/api/appxpackaging/nn-appxpackaging-iappxencryptionfactory) | opened version |
| [EXP] | EXP | Signed packages in [MSIX] and in a Microsoft Terminal release, see below | MIT |
| [EXP-W] | EXP | Own experiments with files signed from this specification, with deliberate deviations, and by `signtool` 10.0.28000.3231; judged by `WinVerifyTrust`, `signtool verify` and `Add-AppxPackage` | Windows 11 build 26300.10253, 2026-12-26 |
| [EXP-E] | EXP | Own experiments with encrypted packages from `makeappx` 10.0.28000.3231 and `IAppxEncryptionFactory3`, signed by `signtool` 10.0.28000.3231 and from this specification; judged as in [EXP-W] | Windows 11 build 26300.10253, 2026-12-26 |

The Open Packaging Conventions (ECMA-376 part 2, ISO/IEC 29500-2) define `[Content_Types].xml` in general. That text was not opened; all statements about this file come from [MSIX] and [EXP].

Supporting only, never the basis of a statement: jsign `APPXFile.java`, osslsigncode `appx.c`, relic `signappx`. They describe the same ranges, order and GUIDs.

### Class EXP: recomputation from published packages

[EXP] checks rules against packages that were signed with Windows tools and published by Microsoft. The versions of Windows and of the tools are unknown.

- **Input:** all packages in the repository [MSIX]; `Microsoft.WindowsTerminal_1.25.3551.0_8wekyb3d8bbwe.msixbundle` from the [Terminal release v1.25.3551.0](https://github.com/microsoft/terminal/releases/tag/v1.25.3551.0)
  (SHA-256 `c55eefd61f33dd4c5d76308de5894d38e117c75ea5f47837cfba760ff3b32854`); the packages inside the bundles.
- **Method:** parse the zip records, decode the signature, recompute every digest with the rules of this document, compare.
- **Result:** 150 intact signed files (5 bundles, 145 packages, 115 of them inside the bundles) pass all checks. In the five test files whose names say what was damaged (`SignedTamperedCD`, `SignedTamperedBlockMap`,
  `SignedTamperedContentTypes`, `SignedTamperedCodeIntegrity`, `SignatureNotLastPart`) exactly the matching digest differs; for `SignatureNotLastPart` these are AXPC and AXCD.
  Files without ZIP64 end records (21, three of them with a signature that does not match) were left out. 69 unsigned files from the packer serve for comparison.

## File layout

### Package files

| File in the zip | Content | In the block map |
|---|---|---|
| payload files | the app | yes |
| `AppxManifest.xml` | identity and description of a package | yes |
| `AppxMetadata/AppxBundleManifest.xml` | the same for a bundle, instead of `AppxManifest.xml` | yes |
| `AppxBlockMap.xml` | hashes of the files | no |
| `[Content_Types].xml` | content type per file | no, and it must not be |
| `AppxMetadata/CodeIntegrity.cat` | catalog of the executable files | no |
| `AppxSignature.p7x` | signature | no |

- **APP-01** These names and roles: [FOOTPRINT]; [MSIX] [AppxPackageObject.cpp L47](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/unpack/AppxPackageObject.cpp#L47). `[Content_Types].xml` in the block map is an error:
  [AppxBlockMapObject.cpp L70](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/unpack/AppxBlockMapObject.cpp#L70). The last column for the catalog and the signature: [EXP]
- **APP-02** A file has exactly one of the two manifests. With `AppxMetadata/AppxBundleManifest.xml` it is a bundle. [MSIX] AppxPackageObject.cpp, same function
- **APP-03** The writer puts `AppxManifest.xml` (or the bundle manifest), `AppxBlockMap.xml` and `[Content_Types].xml` last, in this order. [MSIX] [AppxPackageWriter.cpp L68](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/pack/AppxPackageWriter.cpp#L68); [EXP]
- **APP-04** In a signed file, `AppxMetadata/CodeIntegrity.cat` (if present) and `AppxSignature.p7x` follow after `[Content_Types].xml`. `AppxSignature.p7x` is the last file in the data and the last entry in the central directory. The directory has the order of the files. [EXP], all 150 files

### Zip records

All numbers are little-endian. Record layouts are in [APPNOTE]: local file header 4.3.7, data descriptor 4.3.9, central directory header 4.3.12, ZIP64 end record 4.3.14, ZIP64 locator 4.3.15, end record 4.3.16, ZIP64 extra field 4.5.3.

- **APP-10** Order in the file: for each file local header, data, optional data descriptor; then the central directory, the ZIP64 end record, the ZIP64 locator, the end record. No data between the end of the central directory and the end records. [MSIX] [ZipObjectReader.cpp L67](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/unpack/ZipObjectReader.cpp#L67)
- **APP-11** Compression methods: 0 (stored) and 8 (deflate) only. [MSIX] [ZipObject.cpp L186](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/common/ZipObject.cpp#L186)
- **APP-12** The reader rejects entries with one of the flag bits 0, 6, 12, 13, 14 and 15 (encryption and reserved). Bit 3 must be equal in local and central header, and with bit 3 set, CRC and sizes in the local header must be 0. [MSIX] ZipObject.cpp, `LocalFileHeader::Read`, [L292](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/common/ZipObject.cpp#L292)
- **APP-13** File comment length, disk number and archive comment length are 0. [MSIX] ZipObject.cpp, `CentralDirectoryFileHeader::Read`, `EndCentralDirectoryRecord::Read`
- **APP-14** Two forms of file entries are in use: [MSIX] ZipObject.cpp, constructors and `SetData`; both forms in [EXP]

| Field | Form A, used by the packer | Form B, used for files added by the signer |
|---|---|---|
| Version needed, both headers | 45 | 20 |
| Version made by (central) | 45 | 45 |
| Flags, both headers | `0x0008` | `0x0000` |
| CRC, sizes in the local header | 0 | the real values |
| Data descriptor | signature `0x08074B50`, CRC, compressed size (8 bytes), uncompressed size (8 bytes) | none |
| Extra field in the local header, attributes, comments | none, 0 | none, 0 |

- **APP-15** A size or offset above `0xFFFFFFFE` is stored as `0xFFFFFFFF` and as 8 byte value in a ZIP64 extra field of the central header. The field contains only the values that need it, in the order uncompressed size, compressed size, offset. [APPNOTE] 4.5.3; [MSIX] [ZipObject.hpp L233](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/inc/internal/ZipObject.hpp#L233)
- **APP-16** ZIP64 end record: size field 44, both versions 45, disk numbers 0, both entry counts equal, size and offset of the central directory. Locator: disk 0, offset of the ZIP64 end record, 1 disk in total. [MSIX] ZipObject.cpp, both constructors; [EXP]
- **APP-17** The end record always refers to ZIP64: counts `0xFFFF`, size and offset `0xFFFFFFFF`. The disk numbers are 0 in signed files. It does not depend on the content. [MSIX] [ZipObject.cpp L442](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/common/ZipObject.cpp#L442); [EXP]
- **APP-19** The central directory of unsigned and signed files differs. **Signing writes it again:** [EXP], no exception in 69 unsigned and 155 signed files

| | Unsigned, from the packer | Signed |
|---|---|---|
| Sizes and offset in every central header | `0xFFFFFFFF` | the real values, if they fit (APP-15) |
| Extra field in every central header | 28 bytes: `01 00 18 00`, uncompressed size, compressed size, offset (8 bytes each) | none |
| Disk numbers in the end record | `0xFFFF` | 0 |

  The writer in [MSIX] produces the form of the right column directly. A reader has to accept both.
- **APP-18** File names in the zip use `/` and percent encoding with upper-case hex digits. Encoded are: space, `! # $ % & ' ( ) + , ; = @ [ ] ^ { }`, the grave accent, and every byte of the UTF-8 form of characters above U+007F. `[Content_Types].xml` itself is not encoded.
  [MSIX] [Encoding.cpp L19](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/common/Encoding.cpp#L19), [AppxPackageWriter.cpp L170](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/pack/AppxPackageWriter.cpp#L170)

> **GAP G53 (filled, EXP):** which zip structures does Windows accept? ([EXP-W]) `signtool` signs packages without ZIP64 records, with other orders of the files, version numbers, times, flags for UTF-8 and compression level, extra fields, an archive comment, and
> with bytes in front of or between the files. The signed file always has the ZIP64 records and the central directory in the signed form of APP-19; anything else is a digest error. Windows does not count bytes between the files.
> *Choice:* such bytes are dropped. Files with the data descriptor flag need sizes of 8 bytes if their version is 45 or higher, otherwise of 4 bytes. Windows refuses other files or writes an invalid package, so they are rejected.

### Content types

- **APP-20** `[Content_Types].xml` has the root `Types` in the namespace `http://schemas.openxmlformats.org/package/2006/content-types`, with `Default` elements (attributes `Extension`, `ContentType`) and `Override` elements (`PartName`, `ContentType`). `PartName` is `/` plus the encoded name (APP-18).
  [MSIX] [ContentTypeWriter.cpp L14](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/pack/ContentTypeWriter.cpp#L14)
- **APP-21** A signed file has these `Override` entries: [MSIX] same comment, lines 21 and 22; [EXP]

| PartName | ContentType | When |
|---|---|---|
| `/AppxSignature.p7x` | `application/vnd.ms-appx.signature` | always |
| `/AppxMetadata/CodeIntegrity.cat` | `application/vnd.ms-pkiseccat` | if the catalog exists |

- **APP-22** `makeappx` does not write these entries. They are added when the file is signed. [EXP]: missing in the unsigned files from the packer, present in all signed ones

## Identity

- **APP-30** `Identity` in the manifest has `Name`, `Publisher` and `Version` (required) and `ProcessorArchitecture` and `ResourceId` (optional). A missing architecture means `neutral`. [IDENTITY]; [MSIX] [AppxPackageInfo.cpp L38](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/common/AppxPackageInfo.cpp#L38)
- **APP-31** `Publisher` must be exactly the subject name of the signing certificate. The comparison is sensitive to case and white space. For bundles the `Identity` of the bundle manifest is used. [HOWSIGN], [IDENTITY]; [MSIX] [AppxPackageObject.cpp L110](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/unpack/AppxPackageObject.cpp#L110)
- **APP-32** The text form of the subject is the one of `CertNameToStr` with `CERT_X500_NAME_STR` and `CERT_NAME_STR_REVERSE_FLAG`: the name parts in reverse order of the certificate, separated by comma and space, for example `CN=..., O=..., L=..., S=..., C=US`. [MSIX] [SignatureValidator.cpp L473](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/PAL/Signature/Win32/SignatureValidator.cpp#L473)
  The keywords and quoting rules of the same Windows function are listed in [clickonce.md](clickonce.md), CO-40 to CO-46. .NET: `X509Certificate2.Subject`
- **APP-33** *Choice:* if the texts differ, stop with an error that shows both. Never change the manifest: it is covered by the block map, and the publisher is part of the package identity.
- **APP-34** Package full name: `<Name>_<Version>_<Architecture>_<ResourceId>_<PublisherId>`; the resource id may be empty. Package family name: `<Name>_<PublisherId>`. [PKGID]; [MSIX] [AppxPackageInfo.hpp L131](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/inc/internal/AppxPackageInfo.hpp#L131)
- **APP-35** Publisher id: SHA-256 of the publisher text in UTF-16LE without terminator; take the first 8 bytes; append one zero bit; write the 65 bits as 13 digits of 5 bits, most significant first, with the alphabet `0123456789abcdefghjkmnpqrstvwxyz`.
  [MSIX] [AppxPackageInfo.hpp L91](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/inc/internal/AppxPackageInfo.hpp#L91), [Encoding.cpp L348](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/common/Encoding.cpp#L348)
- **APP-36** Test vector, computed with APP-35: `CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US` gives `8wekyb3d8bbwe`. [PKGID] names this value as the publisher id of Microsoft
- **APP-37** The key usage of the certificate must be missing or contain digital signature. [HOWSIGN]
- **APP-38** A manifest whose publisher contains `OID.2.25.311729368913984317654407730594956997722=1` is meant to stay unsigned. The part must be removed before signing. [UNSIGNED] *Choice:* reject such packages; APP-31 fails anyway for a normal certificate.

A signer needs APP-31 and APP-32. The full name and the publisher id are only needed for display and for checks.

## Block map and hash algorithm

- **APP-40** `BlockMap` has the attribute `HashMethod`: [BLOCKMAP], [SIGNAPP]

| HashMethod | Algorithm |
|---|---|
| `http://www.w3.org/2001/04/xmlenc#sha256` | SHA-256, default |
| `http://www.w3.org/2001/04/xmldsig-more#sha384` | SHA-384 |
| `http://www.w3.org/2001/04/xmlenc#sha512` | SHA-512 |

- **APP-41** The digest algorithm of the signature must be the algorithm of the block map. Otherwise signing fails with 0x8007000B. SHA-1 is not possible. [HOWSIGN], [PROGSIGN], [SIGNAPP]
- **APP-42** Before signing, the package content must match the block map. Windows checks this when it signs. [HOWSIGN], event 152
  *Choice:* compare all files with their hashes. The signing functions of Windows find missing, additional and resized files, but signed a package where one byte was changed, which then cannot be installed. ([EXP-W])
- **APP-43** Each `File` has `Name` (with `\` as separator, not percent encoded), `Size` (uncompressed) and `LfhSize` (size of its local file header, at least 30). [BLOCKMAP]; [MSIX] AppxBlockMapWriter.cpp; [EXP]
- **APP-44** Each `Block` stands for 65536 uncompressed bytes, the last one for the rest. `Hash` is the base64 hash of the uncompressed block. `Size` is the compressed size of the block and present only if the file is compressed. [BLOCKMAP]
- **APP-45** A newer block map can contain `FileHash` elements in the namespace `http://schemas.microsoft.com/appx/2021/blockmap` with the hash of a whole file, for files larger than one block. [MSIX] [AppxBlockMapWriter.cpp L13](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/pack/AppxBlockMapWriter.cpp#L13)
- **APP-46** Consequence of APP-43 and APP-44: a signer must not recompress files or change local headers of files that are in the block map. *Derived*

## Detecting and reading a signature

1. Read the end record, the locator, the ZIP64 end record and the central directory (APP-10 to APP-17).
2. **APP-50** The file is signed if it contains `AppxSignature.p7x`. [MSIX] AppxPackageObject.cpp L47
3. **APP-51** The uncompressed content starts with the four bytes `50 4B 43 58` (`PKCX`). After them follows the DER encoded PKCS#7 `ContentInfo` up to the end. [MSIX] [AppxSignature.hpp L33](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/inc/internal/AppxSignature.hpp#L33), [SignatureValidator.cpp L520](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/PAL/Signature/Win32/SignatureValidator.cpp#L520)
4. **APP-52** The reader rejects files larger than 2 MiB. [MSIX] SignatureValidator.cpp L512
5. **APP-53** Read the digests from the signed content (APP-60, APP-61). Compute them again (APP-65 to APP-69) and compare. *Choice:* a package counts as signed if all of them are right and the file ends with the directory of APP-19.

## Digest calculation

### Digest blob

- **APP-60** The digest field of the signed content does not contain one hash but a blob: the four bytes `APPX`, then for each digest a four byte tag and the hash. [MSIX] [AppxSignature.hpp L35](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/inc/internal/AppxSignature.hpp#L35)
- **APP-61** Tags, meaning and order. Meaning: [MSIX] same header; order: [EXP], the same in all signed files. The open reader accepts any order

| Order | Tag | Covers | Required |
|---|---|---|---|
| 1 | `AXPC` | the file records of the zip | yes |
| 2 | `AXCD` | the central directory | yes |
| 3 | `AXCT` | `[Content_Types].xml`, uncompressed | yes |
| 4 | `AXBM` | `AppxBlockMap.xml`, uncompressed | yes |
| 5 | `AXCI` | `AppxMetadata/CodeIntegrity.cat`, uncompressed | if the file exists |

- **APP-62** With SHA-256 each hash has 32 bytes. The blob has 148 bytes with four digests and 184 bytes with five. [MSIX] AppxSignature.hpp L45; [EXP]

> **GAP G50 (filled, EXP):** see APP-61 and APP-65 to APP-69.

> **GAP G91 (filled, EXP):** all digests in the blob have the length of the hash of the block map, and the signature has to use the same hash. Packages with SHA-384 and SHA-512 can be signed and installed. ([EXP-W])

### Ranges

Rules APP-65 to APP-69: [EXP], all 150 intact files; the tampered test files confirm them in the other direction. The meaning of the tags is from [MSIX] (APP-61).

1. **APP-65** Let `s` be the file offset of the local file header of `AppxSignature.p7x`. `s` is the end of all other file records.
2. **APP-66** `AXPC` = hash of the bytes `[0, s)`: all local headers, file data and data descriptors, including `[Content_Types].xml` and the catalog.
3. **APP-67** `AXCD` = hash of the directory that the file would have without the signature, placed at offset `s`. It is the concatenation of
   1. all central directory headers except the one of `AppxSignature.p7x`, exactly as they are written in the signed file (APP-19) and in file order, together `c` bytes for `n` files;
   2. the ZIP64 end record (56 bytes) with both counts `n`, directory size `c` and directory offset `s`;
   3. the ZIP64 locator (20 bytes) with the offset `s + c`;
   4. the end record (22 bytes) of APP-17.
4. **APP-68** `AXCT`, `AXBM`, `AXCI` = hash of the uncompressed content of the file.
5. **APP-69** Blob = `APPX` + `AXPC` + hash + `AXCD` + hash + `AXCT` + hash + `AXBM` + hash, + `AXCI` + hash if the catalog exists.

Test vectors, from [MSIX] `src/test/testData/unpack/` (MIT). All values recomputed:

| | `SignedUntrustedCert-CERT_E_CHAINING.appx` | `TestAppxPackage_x64.appx` | `flat/FlatBundleWithAsset.appxbundle` |
|---|---|---|---|
| SHA-256 of the file | `e0f94c16eab4d7acfb41b1dc23acd8c65d23e71a1805061343e4f4ac7018e34e` | `6a2d3683fa19bf00e58e07d1313d20a5f5735ebbd6a999d33381d28740ee07ea` | `2cb2244502022c95c43a8c86a8c9e9dc93e1954e8c21aad57a9ecf7e9c7aa38a` |
| `s`, `n`, `c` | 7150, 7, 402 | 102909, 14, 1033 | 1427, 3, 208 |
| AXPC | `e880f25ac842eb6cd0415e11a70f5bfeeff137c4080d62ca162ae2af78b0d655` | `48cc84790558c6bdeb2d658c45f7e6d2ad6064703724b2472b9abc1d39b9dc1e` | `cbd05b2be023c81967828fa2caacc19bc1e001f3d354f02997d2471326024015` |
| AXCD | `f795c44133cdc9d1984ca1d4da9b51a99afdd6d38650e40da53f241a30b37c70` | `9e9cb26d23ebaa05239dad4d68e1fe817bc78921bd1f46a0b67feb8a9f3ca1b6` | `f3ad6e2715b8a9ed35c9731cf6fef42995b24f9601f76d45ebbc84bf36355474` |
| AXCT | `53677eb69d335e17def7739561cd51a7395fd069bb34de7077177e5f2634bffb` | `a5b57b293d2064812f57975852a747d15ed5a0ffc66d334873b50638be1f910f` | `3fd9a038f5210c8d260b2e1c83da8e47d703197d6afa16646cb4a9e95dba98c9` |
| AXBM | `679d9d86b3c7632a1d1279ce7a8acd83fc38945078546ad054ad6e48c741d611` | `b7b08acf376040beaeecde8992477ea4da0760ad0a8205a961d1151c51bc6311` | `8cfe16081bc69574b40450370cfe434f47a81fd86d7bcc4b14d1cf07c745ff3a` |
| AXCI | none | `a0c1985dfa4bcb74b9b4df1fbc299e30a7f1cb6d69517c7f6d8ec5e7949312f6` | none |

## Signed content

> **GAP G51 (filled, EXP):** see APP-70 to APP-72. The meaning of the version number is G92.

- **APP-70** The content is `SpcIndirectDataContent` (OID 1.3.6.1.4.1.311.2.1.4). [MSIX] SignatureValidator.cpp L588. The digest algorithm is the one of the block map (APP-41), the digest is the blob of APP-69
- **APP-71** The data type is OID 1.3.6.1.4.1.311.2.1.30. The value has version, GUID and five integers 0. [EXP], in all signed files

| Kind | Version | GUID | GUID bytes in the file |
|---|---|---|---|
| package | `0x01010000` | `0AC5DF4B-CE07-4DE2-B76E-23C839A09FD1` | `4B DF C5 0A 07 CE E2 4D B7 6E 23 C8 39 A0 9F D1` |
| bundle | `0x01010000` | `0F5F58B3-AADE-4B9A-A434-95742D92ECEB` | `B3 58 5F 0F DE AA 9A 4B A4 34 95 74 2D 92 EC EB` |

- **APP-72** Complete DER encoding of type and value for a package; for a bundle only the 16 GUID bytes differ: APP-71

```
30 35                                          SEQUENCE
   06 0A 2B 06 01 04 01 82 37 02 01 1E         OID 1.3.6.1.4.1.311.2.1.30
   30 27                                       SEQUENCE
      02 04 01 01 00 00                        INTEGER 0x01010000
      04 10 4B DF C5 0A 07 CE E2 4D B7 6E 23 C8 39 A0 9F D1
      02 01 00  02 01 00  02 01 00  02 01 00  02 01 00
```

> **GAP G92 (open, no effect):** Some small test packages in [MSIX] have version `0x01000000` instead of `0x01010000`, with otherwise equal rules. What does the number mean? Use `0x01010000`, which all other packages have, up to the newest from 2026.

## Code integrity catalog

> **GAP G52 (filled, EXP and S1):** see APP-80 to APP-86.

- **APP-80** A signed package that contains at least one PE file also contains `AppxMetadata/CodeIntegrity.cat`. Packages without PE files (for example resource packages) and bundles do not. [EXP]: no exception. The extensions of the PE files are `.exe`, `.dll` and `.winmd`. *Choice:* decide by content (a valid PE image), not by extension
- **APP-81** The catalog has two members per PE file: one whose tag is the SHA-1 PE digest, and one whose tag is the SHA-256 PE digest. Both digests are the Authenticode digests of [pe.md](pe.md) of the uncompressed file. Files that have a signature of their own are included with the same rule. [EXP]: 1768 members for 884 PE files, none missing and none without a PE file
- **APP-82** The catalog is of version 2 (algorithm OID 1.3.6.1.4.1.311.12.1.3). The members are sorted by tag in ascending byte order. The SHA-256 members have two attributes, the member information 1.3.6.1.4.1.311.12.2.3 and the indirect data 1.3.6.1.4.1.311.2.1.4 with the SHA-256 digest; the SHA-1 members have only the first. [EXP]
- **APP-83** The catalog has a catalog attribute, a name-value pair with the name `OSAttr` and the value `2:6.2`. Its DER encoding is the same in all catalogs: `30 32 06 0A 2B 06 01 04 01 82 37 0C 02 01 04 24 30 22 1E 0C 00 4F 00 53 00 41 00 74 00 74 00 72 02 04 10 01 00 01 04 0C 32 00 3A 00 36 00 2E 00 32 00 00 00`. [EXP]
- **APP-87** The current `signtool` adds a second attribute `PackageFullName`. ([EXP-W]) The packages published by Microsoft do not have it. *Choice:* leave it out; such packages can be installed.
- **APP-84** The catalog is signed with the same certificate as the package. It has its own timestamp if the package has one. [EXP], all packages with a catalog
- **APP-85** A package with the catalog but without `AppxSignature.p7x` is invalid (0x80080203). [TROUBLE] So the catalog is created when signing, and unsigned output must not contain it.
- **APP-86** Two identical PE files in one package have one pair of members each, so a tag can occur twice. [EXP]: `CentennialCoffee.appx` has 10 PE files with 9 distinct digests and 20 members *Choice:* one pair for equal files; Windows accepts that. ([EXP-W])

The encoding of members, of the member information and of the catalog itself is specified in [catalog.md](catalog.md). The catalog in `TestAppxPackage_x64.appx` (2528 bytes, 4 members, MIT licensed test data) can serve as a complete example.

## Writing the signature

[EXP] shows what Windows tools leave behind: in all signed files `[Content_Types].xml`, the catalog and the signature are in form B (APP-14) and compressed with deflate, while unsigned files from `makeappx` have `[Content_Types].xml` in form A. So `[Content_Types].xml` is written again when a file is signed.

1. **Check** the input: block map hash equal to the signature hash (APP-40, G91), publisher (APP-31), block map matches content (APP-42), no encryption.
2. **Remove** an existing signature (next section). For a bundle, sign the inner packages first (section "Bundles").
3. **Cut** the file at the local header of `[Content_Types].xml`. *Choice:* if other files follow it, move `[Content_Types].xml` to the end and copy the raw records of the other files unchanged. Their central headers need the new offsets (step 6).
4. **Write `[Content_Types].xml`** in form B: the old content plus the `Override` entries of APP-21. Keep all other entries.
5. **Write `AppxMetadata/CodeIntegrity.cat`** in form B if APP-80 applies: create the catalog, sign it, add the timestamp.
6. The current position is `s`. Build the central headers of all files in the signed form of APP-19: keep version made by, version needed, flags, method, time, date, CRC and name of the old header; write the real sizes and offsets into the 4 byte fields; drop the ZIP64 extra field where it is not needed (APP-15).
   Compute the blob (APP-65 to APP-69) with these headers.
7. Create the PKCS#7 message with APP-70 to APP-72, sign it, add the timestamp.
8. **Write `AppxSignature.p7x`** in form B: `PKCX` + message.
9. Write the central directory in the order of the files, with exactly the headers of step 6 and the entry of the signature last, then the ZIP64 end record, the locator and the end record with the final values.

- **APP-90** Deflate is used for all three files in [EXP]. *Choice:* do the same. The content is digested uncompressed, except by AXPC, which is computed after compression.
- **APP-91** *Choice:* use the current time for the new entries. Encoding: [APPNOTE] 4.4.6.
- **APP-92** `[Content_Types].xml` can be changed freely because it is not in the block map (APP-01) and is digested after the change (APP-66, APP-68). *Derived*
- **APP-93** *Choice:* the file is not changed before the signature is complete. Files in front of `[Content_Types].xml` are not written again.

## Removing the signature

- **APP-95** *Derived* (APP-04, APP-21, APP-85): remove `AppxSignature.p7x` and `AppxMetadata/CodeIntegrity.cat`, remove their two `Override` entries, rewrite `[Content_Types].xml`, the central directory and the end records. All other bytes stay.
- **APP-96** A re-signed package is no longer identical to the first one, and Windows refuses to install it over an installed package with the same full name. [TROUBLE] Warn the user; the version must be raised.

> **GAP G93 (filled, EXP):** `signtool` replaces the signature, the catalog and their content types when a package is signed again. `signtool remove /s` does not support packages. ([EXP-W])

## Bundles

- **APP-100** A bundle contains the packages as stored (uncompressed) zip files. [MSIX] [AppxPackageObject.cpp L235](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/unpack/AppxPackageObject.cpp#L235); [EXP]
- **APP-101** The bundle manifest lists each package with `FileName`, `Offset` and `Size`. `Offset` is the position of the first byte of the package data in the bundle, after the local header. `Size` is the size of the package. [BUNDLE]; exact position: [EXP]
- **APP-102** A *flat* bundle does not contain some or all packages. Their entries have no `Offset`; the files are next to the bundle. [MSIX] AppxPackageObject.cpp L235 ff.; [EXP] `FlatBundleWithAsset.appxbundle`
- **APP-103** The block map of a bundle contains only `AppxMetadata\AppxBundleManifest.xml`. [MSIX] [AppxPackageObject.cpp L203](https://github.com/microsoft/msix-packaging/blob/25a65f5c1690930813bcc10cdf1d59fa865f2bb1/src/msix/unpack/AppxPackageObject.cpp#L203); [EXP]
- **APP-104** The bundle is signed with the same rules as a package, with the bundle GUID (APP-71), without catalog (APP-80) and with the publisher of the bundle manifest (APP-31). [EXP]
- **APP-105** The packages inside the bundle are covered by AXPC. *Derived* (APP-66). The packages of a flat bundle are not covered, only their entries in the manifest are.
- **APP-106** In the four signed bundles of [EXP] that contain packages, all 115 inner packages are signed, with the same certificate as the bundle.

> **GAP G54 (filled, EXP):** `signtool` signs the inner packages, see the rules below. The question was: APP-100 to APP-106 describe the result. Open: does `signtool` sign the inner packages itself? [SIGNAPP] says that it signs all packages in the bundle recursively. [SIGNOV] says that only the bundle needs a signature, because it covers the packages.
> If inner packages are signed, their sizes change and with them all following offsets, the bundle manifest, its block map and the content of the bundle.

Rules, in this order:

1. *Choice:* sign all inner packages, also if they are signed already. `signtool` does the same. ([EXP-W])
2. A bundle with unsigned inner packages passes `signtool verify` but does not install (`0x800B0100`), and `signtool`
   signs them as well. ([EXP-W]; [SIGNOV] is wrong here)
3. **Signing inner packages:** rebuild the bundle: sign each package, write the packages stored, update `Offset` and `Size` of every entry (APP-101), write the bundle manifest behind the packages, compute its block map entry (APP-43, APP-44), write the block map, then continue with step 4 of "Writing the signature".
   *Choice:* the bundle manifest is stored without compression. Then the block map needs no compressed sizes. Such bundles can be installed. ([EXP-W])

## Encrypted packages

- **APP-110** `makeappx` can encrypt packages and bundles; the results have the extensions `.eappx`, `.emsix`, `.eappxbundle`, `.emsixbundle`. An API exists for this. [MAKEAPPX], [ENCAPI]

No Microsoft document describes the format of these files. All following rules are own experiments, [EXP-E]: files from `makeappx encrypt` with the test key and with an own key, and from the API with SHA-256, SHA-384 and SHA-512 and its options for diffusion and page hashing,
were signed by `signtool` and compared with their unsigned form. Then files signed from these rules, with deliberate deviations and with single changed bytes, were judged by `WinVerifyTrust`, `signtool verify` and `Add-AppxPackage`.
Not tested: files larger than 4 GiB, packages with more than one key.

> **GAP G55 (filled, EXP):** how are encrypted packages signed? See APP-111 to APP-138.

### Layout

An encrypted package is no zip file. All numbers are little-endian. Order in the file: header, stored files, footer; behind the footer catalogs and signatures.

- **APP-111** Header. The names of the fields describe what was observed. [EXP-E]

| Offset | Size | Content |
|---|---|---|
| 0 | 4 | `EXPH` for a package, `EXBH` for a bundle |
| 4 | 4 | size of the header |
| 8 | 4 | 0 |
| 12 | 2 | version, 1. Windows does not accept other values |
| 14 | 8 | position of the footer |
| 22 | 8 | size of the footer |
| 30 | 8 | number of entries in the footer |
| 38 | 18 | place of the signature (APP-112), 0 in unsigned files |
| 56 | 18 | place of the catalog (APP-112), 0 if there is none |
| 74 | 8 | number of files without the block map |
| 82 | 4 | size of a key id, 32 |
| 86 | 2 | number of keys, followed by the key ids |
| then | | number of characters of the package full name (2 bytes), and with a length in bytes (2) in front of each: the full name, the cipher `XTS-AES`; |
| then | | diffusion option, 0 or 1 (2 bytes); again with a length in front: the hash method as in APP-40 and the hash of the unpacked block map. Texts are UTF-16 |

- **APP-112** The place of the signature or catalog consists of position (8 bytes), compression (2 bytes; 0 = none, 1 = deflate without zlib header), size of the content (4 bytes) and size in the file (4 bytes). Windows does not check the size of the content. [EXP-E]
- **APP-113** The footer has 40 bytes per file: `EF`, 40 (2 bytes), index of the key or `0xFFFF` if the file is not encrypted (2 bytes), compression as in APP-112 (2 bytes), and with 8 bytes each: id, position, size of the content, size in the file. [EXP-E]
- **APP-114** The positions in header and footer count from the start of the package, also if the package is in a bundle. Only the places of signature and catalog count from the start of the bundle. [EXP-E]
- **APP-115** Encrypted files are padded to a multiple of 512 bytes. The sizes in the footer are those without padding. [EXP-E]
- **APP-116** The last entry of the footer is the block map. It and the manifest are compressed and never encrypted. [EXP-E]
- **APP-117** The block map has the namespace `http://schemas.microsoft.com/appx/2015/blockmap` for `BlockMap` and `File`; `Block` keeps the one of 2010. The attribute `Id` of a file is the id in the footer. [EXP-E]
- **APP-118** The hashes of the blocks belong to the encrypted data including the padding (APP-115), for files without encryption to the content. So all of them can be checked without the key. [EXP-E]
- **APP-119** `makeappx encrypt` always creates a block map with SHA-256, whichever hash the source package has. The API can create others. [EXP-E]
- **APP-120** A bundle contains the encrypted packages as they are. The bundle manifest names their position and size, which are also in the footer. Flat bundles (APP-102) have no entries for their packages. [EXP-E]

### Catalog

- **APP-121** If the package contains PE files, `makeappx` and the API already create the catalog of APP-80 to APP-82, in the unsigned form of [catalog.md](catalog.md). It is stored behind the footer. For a bundle, the catalogs of all its packages follow behind the footer of the bundle, which has no catalog of its own. [EXP-E]
- **APP-122** Signing adds a signature to this catalog and keeps the list of files as it is. So the key is not needed to sign: Windows signs packages with a key it does not know, and installs them. [EXP-E]

### Digest calculation

- **APP-125** The digest is a blob as in APP-60, but it starts with `EAPX` and has these parts, in this order. All hashes have the algorithm of the block map. [EXP-E]

| Order | Tag | Covers |
|---|---|---|
| 1 | `AXEH` | the header without the bytes 38 to 73, the places of signature and catalog |
| 2 | `AXEF` | the footer |
| 3 | `AXEB` | the block map as stored, compressed |
| 4 | `AXPC` | everything between header and footer |
| 5 | `AXBM` | the block map, unpacked |
| 6 | `AXCI` | package: the signed catalog, unpacked. Bundle: everything between its footer and its signature, as stored: catalogs and signatures of all its packages. Missing if there is nothing |

- **APP-126** With SHA-256 the blob has 184 bytes without and 220 bytes with `AXCI`. A wrong, a missing and a moved part are errors (0x80096010). [EXP-E]
- **APP-127** `AXPC` of a bundle covers the headers of its packages with the final places of their signatures and catalogs. [EXP-E]

Test vectors: the files signed by `signtool` in `SigningServer.Tests/TestFiles/signed`.

| | `Signed.emsix` | `Signed.emsixbundle` |
|---|---|---|
| SHA-256 of the file | `b8d7447827fd4d6203da5a0c5aad22d30ef81997917ee5f4f66b1178b978e93d` | `6794b5d775aa4c6182ece037baccfe5520a76d7bfa9c76d19de8871b30279412` |
| Header size; footer position and size | 344; 7131, 200 | 354; 15740, 160 |
| Catalog and signature: position, stored size | 7331, 1384; 8715, 1455 | none; 21569, 1456 |
| AXEH | `721722e14710ea0e78fd5eb60f5723b397de70549bc55fd8e6d7085e3f0840c5` | `c92909a71fa1b8ad9d37bd45e85606c5711cda47d52a637e4690b81ca91d4c0c` |
| AXEF | `667affd14b0658321a402a8142a4ad54c2130d3a689e0c3680ff1441182d8340` | `fd3b7aae2174b28f4aa32327f71d709f16b7c863cf53ab49d17520e00f183ff1` |
| AXEB | `26ce6f4dc59efdb7a803281f00cd4d11129f9e430133dff04ab4a470ee4e8faa` | `1d5c8b5d7b92d6b92d9f1d9a7064c8efcf0b5663bd163591366f2e19dfafdb34` |
| AXPC | `c21236d6dc514d63fe99190f2c159524eeeea9269c7bc0407231d56e33575c31` | `8adccc72bfca8c98b31ea8cf5cbb96d5fc5d078b518c313f057d1e5211788b6d` |
| AXBM | `82d18549a7a472f311a190e7e7fcc73ff127de54e401ed08fe82631120050778` | `99887c4db5892304e55d62b27d75acf96aff295a2eddc04e4ab2b54928ca5efb` |
| AXCI | `8fe64abd7dc7d83a464d2a343b36d044da0cbe80d83f7f494240bcc040056553` | `4c7963a2b1b9f340e0efc2d6af04191da8d66f933ef0b58d95b9bcf40c192620` |

### Signed content

- **APP-130** The signed content has the structure of APP-70 to APP-72 with these values. `WinVerifyTrust` and the installation do not check them; use the ones of Windows. [EXP-E]

| Kind | Version | GUID | GUID bytes in the file |
|---|---|---|---|
| package | `0x01000000` | `CF78C6DE-64A2-4799-B506-89ADFF5D16D6` | `DE C6 78 CF A2 64 99 47 B5 06 89 AD FF 5D 16 D6` |
| bundle | `0x01000000` | `D1D04F0C-9ABA-430D-B0E4-D7E96ACCE66C` | `0C 4F D0 D1 BA 9A 0D 43 B0 E4 D7 E9 6A CC E6 6C` |

- **APP-131** The signature is stored as `PKCX` + PKCS#7 like in APP-51. Windows compresses it; uncompressed signatures are accepted as well. [EXP-E]

### Writing the signature

1. **APP-132** Check the input. `signtool` refuses another publisher and another hash algorithm (0x8007000B, APP-31 and APP-41), and files whose manifest, block map, footer or hash of the block map in the header do not match. [EXP-E]
   *Choice:* the encrypted files are compared with the block map as well (APP-118). `signtool` signs a package with a changed encrypted file, but it cannot be installed (0x80080207).
2. **APP-133** Remove everything behind the footer. For each package of the bundle in the order of their position, then for the bundle or for the single package: append the signed catalog if there is one, enter its place in the header, compute the blob, append the signature, enter its place. [EXP-E]
   Nothing else changes; positions, manifest and block map of a bundle stay as they are.
3. **APP-134** The signature has to end with the file. Windows does not recognize a package with data behind it (0x800B0003). [EXP-E]
   *Choice:* catalogs and signatures have to follow the footer without gaps, otherwise the file is refused as damaged. `signtool` drops additional data behind an unsigned bundle.
4. **APP-135** All packages of a bundle have to be signed, as in unencrypted bundles: `WinVerifyTrust` accepts a bundle with unsigned packages, but it cannot be installed (0x800B0100). A catalog without signature is accepted by both. [EXP-E] *Choice:* it is always signed, as `signtool` does.
5. **APP-136** *Choice:* the file is not changed before all signatures are complete. `signtool` leaves a changed bundle without valid signature if it fails.

### Signing again and removing the signature

- **APP-137** `signtool` replaces catalogs and signatures when a package is signed again; the result is the same as for the unsigned file. `signtool remove` does not support these files. [EXP-E]
- **APP-138** *Choice:* removing the signature removes all signatures of a bundle, sets their places to 0 and stores the catalogs without signature. Catalogs must not be removed, because they cannot be created again without the key.

## Validation and error cases

| Case | Handling | Windows error |
|---|---|---|
| Publisher differs from the certificate subject | reject | 0x8007000B, event 150 [HOWSIGN] |
| Digest algorithm differs from the block map | reject | 0x8007000B, event 151 [HOWSIGN] |
| Content differs from the block map | reject | 0x8007000B, event 152 [HOWSIGN]; 0x80080207 [TROUBLE] |
| Manifest or block map missing, catalog without signature | reject; for the catalog see APP-95 | 0x80080203 [TROUBLE] |
| Interleaved OPC parts, OPC relationships | reject | 0x80080201, 0x80080202 [TROUBLE] |
| Damaged zip structure, data between directory and end records | reject | 0x80080206 [TROUBLE]; APP-10 |
| Compressed package in a bundle | reject | APP-100 |
| Encrypted zip entries | reject | APP-12 |
| Encrypted package with damaged header or footer | reject | 0x800B0003, 0x8007000D, 0x80080205, 0x80080206 [EXP-E] |
| Sizes behind the data of a file do not have the length that belongs to its version | reject | G53 |
| File larger than 4 GiB | write ZIP64 fields where needed (APP-15); not tested on Windows | |

## How to verify the result on Windows

```powershell
signtool verify /pa /v package.msix
Get-AuthenticodeSignature package.msix
Add-AppxPackage package.msix          # with the certificate chain in the trusted stores of the machine
```

If one of them fails, read the event log `Microsoft-Windows-AppxPackaging/Operational` ([HOWSIGN]). It names the failing check. The tests of [MSIX] can check everything except AXPC and AXCD on Linux; the test vectors above cover these two.

## Contradictions in the sources

- [SIGNAPP] and [SIGNOV] disagree about inner packages of a bundle, see G54.
- [HOWSIGN] prints the hash method URIs with `https://`. [BLOCKMAP], [SIGNAPP], [MSIX] and all files in [EXP] use `http://`. Use `http://`.
- [SIGNAPP] and [HOWSIGN] say that `signtool` uses SHA-1 if `/fd` is missing. Current versions demand the option ([SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)). No effect on the format.
- [BUNDLE] marks `Offset` as required. Flat bundles have entries without it (APP-102).
- [MSIX] checks the header of the blob with a condition that combines three tests with "and", so it accepts blobs that violate only one of them. Do not copy that check; require `APPX`, a length of 148 or 184 and the tags of APP-61.

## Gaps

| Id | State | Effect on an implementer |
|---|---|---|
| G50 | filled (EXP) | none |
| G51 | filled (EXP) | none |
| G52 | filled (EXP, S1) | none; duplicates and unusual PE files are a choice (APP-80, APP-86) |
| G53 | filled (EXP) | none |
| G54 | filled | sign unsigned inner packages first |
| G55 | filled (EXP) | none |
| G91 | filled (EXP) | none |
| G92 | open | none |
| G93 | filled (EXP) | none |
