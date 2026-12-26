# Catalog files (cat)

**Status: signing an existing catalog: complete and implemented. Creating a catalog: complete for PE files and for files that are hashed as a whole.**
SigningServer creates only catalogs of version 2 for the PE files of [app packages](app-package.md).
Members of other formats (cabinets, installer packages, ...) are open.
Filled gaps: G20, G21, G22. Open gaps: G75, G76, G77.

## Scope

1. Signing an existing catalog, and replacing or removing its signature.
2. Creating a new catalog of version 1 or 2.

Out of scope: installing catalogs into the Windows catalog database, hardware ids and other attributes that drivers need, page hashes.
The signature is specified in [signature.md](signature.md), timestamps in [timestamp.md](timestamp.md), the digest of PE files in [pe.md](pe.md).

Conventions: hex bytes are DER. *Derived* marks a statement that follows from the statements named with it.
*Choice* marks a decision of this project; it has no source, needs none and is not a claim about Windows.

## Sources

All opened on 2026-12-25.

| Key | Class | Source | Version, licence |
|---|---|---|---|
| [CAESO] | S1 | [[MS-CAESO] PDF](https://download.microsoft.com/download/0/3/4/034A8114-5DA1-4C65-8581-C48EDD189437/%5BMS-CAESO%5D.pdf), definition of `CertificateTrustList` | v20130625, Open Specification |
| [SDK] | S1 | `mscat.h`, `WinTrust.h`, `wincrypt.h` in [Microsoft.Windows.SDK.CPP 10.0.28000.3231](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP/10.0.28000.3231) | proprietary, only names, numbers and restated facts |
| [MAKECAT] | S1 | [MakeCat](https://learn.microsoft.com/en-us/windows/win32/seccrypto/makecat) | page metadata 2025-03-12 |
| [PECOFF] | S1 | [PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format), appendix A | live page |
| [NEWCAT] | S1 | [New-FileCatalog](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/new-filecatalog) | page metadata 2026-08-10 |
| [SIGNTOOL] | S1 | [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) | page metadata 2026-11-20 |
| [ARCADE] | S2 | [dotnet/arcade Microsoft.DotNet.Build.Tasks.FileCatalog](https://github.com/dotnet/arcade/tree/25a7bbd6d67312a4e8ac898e99d6a01a74ff1cd9/src/Microsoft.DotNet.Build.Tasks.FileCatalog) and its [tests](https://github.com/dotnet/arcade/blob/25a7bbd6d67312a4e8ac898e99d6a01a74ff1cd9/src/Microsoft.DotNet.Build.Tasks.FileCatalog.Tests/CatalogTests.cs) | commit 25a7bbd6, MIT, .NET Foundation |
| [PSCAT] | S2 | [PowerShell CatalogHelper.cs](https://github.com/PowerShell/PowerShell/blob/6460b241f9291c850a0df92000b3544191739748/src/System.Management.Automation/security/CatalogHelper.cs) | commit 6460b241, MIT |
| [RFC2985] | S2 | [RFC 2985, PKCS #9 v2.0](https://www.rfc-editor.org/rfc/rfc2985.txt) | |
| [EXP-C] | EXP | 126 public catalogs, see [Observations](#observations) | |

[ARCADE] is a managed catalog generator for version 2. It is a second description of the same facts, written to give the same result as `makecat.exe`,
and its tests contain members that `makecat.exe` made. It covers only files that are hashed as a whole.

## File layout

- **CAT-01** A catalog file is one DER encoded `ContentInfo` with content type signedData. There is no header around it. ([ARCADE] `EncodePkcs7SignedDataEnvelope`; [EXP-C])
- **CAT-02** `SignedData.contentInfo.contentType` is szOID_CTL, 1.3.6.1.4.1.311.10.1, and the content is a `CertificateTrustList`. ([CAESO]; [SDK]; [EXP-C])
- **CAT-03** The `CertificateTrustList` SEQUENCE is placed directly into the `[0] EXPLICIT` content, not into an OCTET STRING. ([ARCADE]; [EXP-C])

## Part 1: signing an existing catalog

### Reading

- **CAT-10** The state of a catalog is given by `signerInfos`. An unsigned catalog has an empty `digestAlgorithms` set, no certificates and an empty `signerInfos` set. ([ARCADE])
- **CAT-11** *Choice:* read the outer structure as BER and keep the exact bytes of the `CertificateTrustList`. Reject the file if the content type is not szOID_CTL.
- **CAT-21** *Choice:* a catalog counts as signed if it has a signer whose messageDigest attribute is the digest of the content (CAT-13), and if the file ends with the message. Windows rejects catalogs with data behind it (own experiment, Windows 11 build 26300.10253).

### Signed content

- **CAT-12** The `contentInfo` is taken over byte for byte. Nothing in the `CertificateTrustList` changes by signing, neither the date nor the identifier.
  (*Derived:* the signature of CAT-13 is made over these bytes; [ARCADE], comments: certificates and signers are added at signing time)
- **CAT-13** The messageDigest attribute is the digest of the content octets of the `CertificateTrustList`: everything after the tag and length of its outer SEQUENCE. ([RFC2985] 5.3.2; recomputed in [EXP-C] 1, 2, 4)
- **CAT-14** The contentType attribute is `06 09 2B 06 01 04 01 82 37 0A 01` (szOID_CTL). ([RFC2985] 5.3.1; [EXP-C] 1, 2, 4)
- **CAT-15** There is no `SpcIndirectDataContent` at this level. It appears only inside of members. ([EXP-C])
- **CAT-16** Everything else is as in [signature.md](signature.md): version 1, one signer, sorted certificates, algorithms, timestamp. The attributes SpcSpOpusInfo and SpcStatementType are present in the observed catalogs, but not needed either (SIG-37, SIG-38). ([EXP-C] 1, 2, 4)
- **CAT-17** The digest algorithm of the signature is independent of the catalog version. ([EXP-C] 2: version 1 catalog with SHA-1 members and a SHA-256 signature)

### Writing

1. Take the `contentInfo` bytes. (CAT-11, CAT-12)
2. Build authenticated attributes, signature and timestamp. (CAT-13 to CAT-16)
3. Write a new `SignedData` with `digestAlgorithms`, the kept `contentInfo`, `certificates` and `signerInfos`, and the outer `ContentInfo`. This is the complete file. (CAT-01)

- **CAT-18** Replacing: signers and certificates of the old signature are dropped, the `contentInfo` stays. (*Derived from CAT-12*)
- **CAT-19** Removing: write the unsigned form of CAT-10 with the same `contentInfo`. (*Derived from CAT-10, CAT-12*)
- **CAT-20** If other files refer to the catalog by its hash, sign the catalog first. (*Derived:* signing changes the file)

## Part 2: creating a catalog

### Versions

| | Version 1 | Version 2 | Source |
|---|---|---|---|
| Digest of members | SHA-1 | SHA-256, plus a SHA-1 entry as search key | [MAKECAT], [NEWCAT]; second entry: [ARCADE], [EXP-C] |
| `subjectAlgorithm` | 1.3.6.1.4.1.311.12.1.2 | 1.3.6.1.4.1.311.12.1.3 | [SDK] `mscat.h`; [ARCADE]; [EXP-C] |
| `subjectIdentifier` | hash as text | hash as bytes | [EXP-C]; version 2 also [ARCADE] |
| Member info attribute | 1.3.6.1.4.1.311.12.2.2 | 1.3.6.1.4.1.311.12.2.3 | [SDK] `WinTrust.h`; [ARCADE]; [EXP-C] |

- **CAT-30** SHA-1 catalogs are deprecated and should not be trusted for security decisions. ([NEWCAT]) *Choice:* only version 2.
- **CAT-31** `subjectUsage` is 1.3.6.1.4.1.311.12.1.1 in both versions. ([SDK] `szOID_CATALOG_LIST`; [ARCADE]; [EXP-C])

### ASN.1

```asn1
CertificateTrustList ::= SEQUENCE {
    version           INTEGER DEFAULT 0,                 -- not written
    subjectUsage      SEQUENCE OF OBJECT IDENTIFIER,     -- one entry, CAT-31
    listIdentifier    OCTET STRING OPTIONAL,             -- 16 bytes
    sequenceNumber    INTEGER OPTIONAL,                  -- not written
    ctlThisUpdate     CHOICE { utcTime UTCTime, generalTime GeneralizedTime },
    ctlNextUpdate     CHOICE { utcTime UTCTime, generalTime GeneralizedTime } OPTIONAL,   -- not written
    subjectAlgorithm  AlgorithmIdentifier,               -- OID of the version, NULL
    trustedSubjects   SEQUENCE OF TrustedSubject OPTIONAL,
    ctlExtensions     [0] EXPLICIT SEQUENCE OF Extension OPTIONAL }

TrustedSubject ::= SEQUENCE {
    subjectIdentifier  OCTET STRING,
    subjectAttributes  SET OF Attribute OPTIONAL }

Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF ANY }       -- always one value here
Extension ::= SEQUENCE { extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }

CatNameValue ::= SEQUENCE {          -- 1.3.6.1.4.1.311.12.2.1
    tag    BMPString,
    flags  INTEGER,
    value  OCTET STRING }

CatMemberInfo ::= SEQUENCE {         -- 1.3.6.1.4.1.311.12.2.2, version 1
    subjectGuid  BMPString,
    certVersion  INTEGER }

CatMemberInfo2 ::= CHOICE {          -- 1.3.6.1.4.1.311.12.2.3, version 2
    pe    [0] IMPLICIT NULL,
    flat  [2] IMPLICIT NULL }        -- further choices: see G75
```

Source of `CertificateTrustList` and `TrustedSubject`: [CAESO]. Fields of the other three: [SDK] `WinTrust.h` (`CAT_NAMEVALUE`, `CAT_MEMBERINFO`, `CAT_MEMBERINFO2`), encoding: [EXP-C], [ARCADE].
The names of the two choices in `CatMemberInfo2` are names of this document.

**GAP G20 (filled, EXP and S2):** CAT-40 to CAT-46.

### The list

- **CAT-32** The fields are written in the order of the module; those marked "not written" are left out. ([ARCADE] `EncodeCertificateTrustList`; [EXP-C]: same fields in all 126 catalogs)
- **CAT-33** `listIdentifier` has 16 bytes. They have no meaning for the check; [ARCADE] derives them from the members to get the same file each time. ([ARCADE]; [EXP-C])
  *Choice:* first 16 bytes of the SHA-256 over all member identifiers in the order of CAT-51, as [ARCADE] does.
- **CAT-34** `ctlThisUpdate` is a UTCTime with seconds and `Z`. The time is not relevant for the check. ([ARCADE]; [EXP-C]) *Choice:* the current time.
- **CAT-35** `subjectAlgorithm` has NULL parameters: `30 0E 06 0A 2B 06 01 04 01 82 37 0C 01 03 05 00` for version 2, `... 0C 01 02 05 00` for version 1. ([ARCADE]; [EXP-C])

### Members

- **CAT-40** Digest of a member: PE files use the digest of [pe.md](pe.md), PE-30. An existing signature or its absence makes no difference. ([PECOFF], appendix A; [EXP-C] 4 and SDK set)
- **CAT-41** Files that are hashed as a whole ("flat"): the digest of all bytes. ([ARCADE]; [MAKECAT] calls this the Flat SIP; [EXP-C] 1, 4 and SDK set)
- **CAT-42** The indirect data attribute has the OID 1.3.6.1.4.1.311.2.1.4. Its value is an `SpcIndirectDataContent` as in [signature.md](signature.md) with:

  | Member | `data.type` | `data.value` | Source |
  |---|---|---|---|
  | PE | 1.3.6.1.4.1.311.2.1.15 | `30 0A 03 02 05 A0 A0 04 A2 02 80 00` | [EXP-C] |
  | flat | 1.3.6.1.4.1.311.2.1.25 | `A2 02 80 00` | [ARCADE]; [EXP-C] |

  The PE value differs from the embedded signature: `flags` has the bits 0 (includeResources) and 2 (includeImportAddressTable). They have no influence on the digest (PE-43 in [pe.md](pe.md)). **GAP G22 (filled, EXP)**
- **CAT-43** Version 1 member info: `subjectGuid` is the GUID as text in braces with capital letters, `certVersion` is 0x200, written as `02 02 02 00`. ([EXP-C])

  | Member | GUID |
  |---|---|
  | PE | `{C689AAB8-8E78-11D0-8C47-00C04FC295EE}` |
  | flat | `{DE351A42-8E59-11D0-8C47-00C04FC295EE}` |

- **CAT-44** Version 2 member info: PE `80 00`, flat `82 00`. ([EXP-C]; flat also [ARCADE])
- **CAT-45** Name/value attribute, optional: `tag` is the name, `flags` the type of the attribute, `value` the text in UTF-16LE with a terminating zero character. ([EXP-C]; meaning: [SDK], [MAKECAT])
- **CAT-46** `flags` for a signed plain text attribute with a name is 0x10010001: 0x10000000 signed, 0x00010000 plain text, 0x00000001 name/value pair. ([MAKECAT]; [PSCAT]) DER: `02 04 10 01 00 01`.
  `value` with flag 0x00020000 is binary data given as base64 in the input of MakeCat. ([MAKECAT]) How it is stored was not observed. *Choice:* only text values are written.

**GAP G21 (filled, EXP and S2):** CAT-47 to CAT-53.

- **CAT-47** Version 1: one member per file. `subjectIdentifier` is the SHA-1 digest as text: 40 hex digits with capital letters in UTF-16LE with a terminating zero character, 82 bytes. ([EXP-C]: all 8851 members)
- **CAT-48** Version 1: a member has the member info and the indirect data attribute, both needed. ([EXP-C]: all 8851 members have both) Name/value attributes are optional. ([MAKECAT])
- **CAT-49** Version 2: two members per file. ([ARCADE]; [EXP-C])

  | Member | `subjectIdentifier` | Attributes |
  |---|---|---|
  | SHA-256 | 32 bytes, SHA-256 digest | member info, indirect data with SHA-256, optional name/value |
  | SHA-1 | 20 bytes, SHA-1 digest | member info, optional name/value, no indirect data |

  For a PE file the SHA-1 digest is also the one of PE-30. ([EXP-C] 4)
- **CAT-50** The SHA-1 member is only a search key for older components. The protection comes from the SHA-256 member and the signature. ([ARCADE], comment in `BuildSortedMembers`)
- **CAT-51** Members are sorted ascending by the bytes of `subjectIdentifier`. In version 2 both kinds are mixed. ([ARCADE]; [EXP-C]: all 126 catalogs)
- **CAT-52** Files with the same digest: one member is enough. ([ARCADE] removes repeated identifiers) One observed version 1 catalog has two members with the same identifier and different `File` attributes.
- **CAT-53** Attributes of a member are in DER order, and so are all other sets. ([ARCADE]; [EXP-C]: all members)
- **CAT-54** Empty files cannot be hashed as a member. PowerShell lists them as a name/value attribute of the catalog. ([PSCAT]) *Choice:* report an error.

Names used by Microsoft tools, all optional ([EXP-C]; `FilePath` also [PSCAT]):

| Name | Value | Where |
|---|---|---|
| `File` | file name | member |
| `FilePath` | path relative to the folder that was given; PowerShell reads it when it compares a folder with the catalog | member |
| `OSAttr` | Windows versions, for example `2:10.0` | member or catalog |

MakeCat copies attributes also to the SHA-1 member unless the flag 0x01000000 is given. ([MAKECAT]) *Choice:* copy them.

### Attributes of the catalog

- **CAT-55** An attribute for the whole catalog is an entry in `ctlExtensions` with the OID 1.3.6.1.4.1.311.12.2.1, without `critical`; `extnValue` contains the DER encoding of a `CatNameValue`. ([EXP-C] 2, 4)
- **CAT-56** Without such attributes `ctlExtensions` is left out. ([ARCADE]; [EXP-C] 1)

### Steps

1. For each file decide if it is a PE file or flat, compute the digests. (CAT-40, CAT-41, CAT-54)
2. Build the members with sorted attributes. (CAT-42 to CAT-50, CAT-53)
3. Sort the members and remove repeated ones. (CAT-51, CAT-52)
4. Encode the `CertificateTrustList`. (CAT-31 to CAT-35, CAT-55, CAT-56)
5. Sign it as in part 1, or write the unsigned form of CAT-10.

### Worked examples

**Flat file, version 2.** The file has the 25 bytes `require('./').install();` and LF. SHA-1 `ce38e0912f3260bfb493dcefa1717239df3b9692`, SHA-256 `e07d374c1218641c6f50cd4da6eb202f3e825bd3658aecb369c434582cc468cd`
(recomputed). The two members, equal to the output of `makecat.exe` according to the test of [ARCADE]:

```text
30 2A
   04 14 CE 38 E0 91 2F 32 60 BF B4 93 DC EF A1 71 72 39 DF 3B 96 92
   31 12  30 10 06 0A 2B 06 01 04 01 82 37 0C 02 03  31 02 82 00

30 81 8D
   04 20 E0 7D 37 4C 12 18 64 1C 6F 50 CD 4D A6 EB 20 2F 3E 82 5B D3 65 8A EC B3 69 C4 34 58 2C C4 68 CD
   31 69  30 10 06 0A 2B 06 01 04 01 82 37 0C 02 03  31 02 82 00
          30 55 06 0A 2B 06 01 04 01 82 37 02 01 04  31 47
             30 45  30 10 06 0A 2B 06 01 04 01 82 37 02 01 19  A2 02 80 00
                    30 31 30 0D 06 09 60 86 48 01 65 03 04 02 01 05 00  04 20 <the same 32 bytes>
```

**PE file, version 2.** As above, with `31 02 80 00` in both members and `data` = `30 18 06 0A 2B 06 01 04 01 82 37 02 01 0F 30 0A 03 02 05 A0 A0 04 A2 02 80 00`. ([EXP-C] 4)

**PE file, version 1.** The attributes without `File`, from [EXP-C] 2:

```text
30 4D 06 0A 2B 06 01 04 01 82 37 02 01 04  31 3F
   30 3D  30 18 06 0A 2B 06 01 04 01 82 37 02 01 0F  30 0A 03 02 05 A0 A0 04 A2 02 80 00
          30 21 30 09 06 05 2B 0E 03 02 1A 05 00  04 14 <20 bytes SHA-1>
30 62 06 0A 2B 06 01 04 01 82 37 0C 02 02  31 54
   30 52  1E 4C <{C689AAB8-8E78-11D0-8C47-00C04FC295EE} in UTF-16BE>  02 02 02 00
```

Note the byte orders: BMPString is UTF-16BE, but `subjectIdentifier` of version 1 and `CatNameValue.value` are UTF-16LE.

## Validation and error cases

| Case | Behaviour |
|---|---|
| Content type is not szOID_CTL | not a catalog, error |
| `subjectUsage` is not 1.3.6.1.4.1.311.12.1.1 | *Choice:* error, it is another kind of trust list |
| Catalog with more than one signer | *Choice:* all of them are replaced or removed |
| Member file of a format that is not PE and may have its own digest | error, see G76 |
| Empty member file | error, CAT-54 |

The tests decode signed catalogs, compare their content with the input and check the signature.

## Verifying on Windows

- The catalog itself: `signtool verify /pa /v my.cat`.
- A member: `signtool verify /pa /v /c my.cat file.dll`; add `/hash SHA256` or `/hash SHA1` to choose the search key. ([SIGNTOOL])
- A folder: `Test-FileCatalog` in PowerShell. (named in [NEWCAT])

## Contradictions between sources

| Topic | Sources | Used here |
|---|---|---|
| Digest of scripts in catalogs | [MAKECAT]: a file is hashed by the SIP of its type, the Flat SIP is only used if there is none. [EXP-C] 1: `.psd1` and `.psm1` files, which can be signed, are hashed as a whole | flat for these, see G76 |
| Member info of version 2 | [SDK] has a GUID and a version. [ARCADE] and [EXP-C]: an empty tagged element | `80 00`, `82 00` (CAT-44) |
| Copies of attributes | [MAKECAT]: copied to SHA-1 members unless 0x01000000 is set. [EXP-C] 3: not copied, although the stored `flags` are 0x10010001 | copied; both forms exist |

## Observations

[EXP-C]: public catalogs, read with an ASN.1 dump and a script that lists the structure. No Windows involved.

| No. | File | SHA-256 | What it shows |
|---|---|---|---|
| SDK | 122 files `c/Catalogs/*.cat` in [Microsoft.Windows.SDK.CPP 10.0.28000.3231](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP/10.0.28000.3231) | package: `bd4d044d4ebde9841fcb89572f803ecf617f13740c433a87a5c1bab6e275fece` | version 1: 8851 members, 789 PE and 8062 flat |
| 1 | `Microsoft.PowerShell.Archive.cat` in [Microsoft.PowerShell.Archive 1.2.5](https://www.powershellgallery.com/packages/Microsoft.PowerShell.Archive/1.2.5) | `80ff18a0f1da3c8de428effe7e8f70d3233be546a45d7195a19379aefde81c47` | version 2, flat, `FilePath` |
| 2 | `cat7afc7b670accd8e3cc94cfffd516f5cb.cat` of the SDK set | `05825ae35297e55ee0257dc259ad4c5e1fdef26917814a58f3973bfd5857f940` | version 1 with one PE member |
| 3 | `_manifest/spdx_2.2/manifest.cat` in [PSScriptAnalyzer 1.22.0](https://www.powershellgallery.com/packages/PSScriptAnalyzer/1.22.0) | `3baa38c12817ac1303453c283829dcc306c17ffa6dfc69ed247b3eb54b18ab03` | version 2, SHA-1 members without name/value |
| 4 | `win10/ovpn-dco.cat` in [ovpn-dco-win-3.0.1-amd64.zip](https://github.com/OpenVPN/ovpn-dco-win/releases/download/3.0.1/ovpn-dco-win-3.0.1-amd64.zip) | `1feb27323fe16956a41e6b11f924430cb9e4fa3cdb39dd2157e69f2563560cdc` | version 2 with PE and flat member, driver signed by Microsoft |
| 5 | `runtime/native/xdp.cat` in [XDP for Windows 1.4.0 prerelease, test-signed](https://github.com/microsoft/xdp-for-windows/releases/tag/v1.4.0-prerelease-testsigned-124093aa) | `279707032771664fb3138ecf6e9d18d576e320c84716018e7047664bb49fea23` | version 2 with PE and flat members |

Digests recomputed from the files next to the catalogs:

- 1: `Microsoft.PowerShell.Archive.psd1`, `.psm1` and `ArchiveResources.psd1`: flat SHA-1 and SHA-256 are the identifiers.
- 4: `ovpn-dco.sys` has an embedded signature. Its PE digests with SHA-1 and SHA-256 are the identifiers, the flat digest is not. `ovpn-dco.inf`: flat digests.
- 5: `xdp.sys`: PE digests with SHA-1 and SHA-256 are the identifiers.
- SDK: 374 PE files of the package were found in the catalogs by their PE digest with SHA-1, and 5473 other files by their flat SHA-1.

Repeat with: `openssl asn1parse -inform DER -in <file> -i`.

## Gaps

| Id | State | Effect |
|---|---|---|
| G20 | filled (EXP, S2) | none |
| G21 | filled (EXP, S2) | none |
| G22 | filled (S1, EXP) | none |

> **GAP G75 (open):** Which member info values of version 2 exist besides `[0]` for PE and `[2]` for flat files, and what decides the choice?
> Effect: members of other formats cannot be created in version 2.

> **GAP G76 (open):** Which file types are hashed by their own format in a catalog, and which are hashed as a whole? Known: PE by its format, `.psd1`, `.psm1`, `.js` and `.inf` as a whole.
> Effect: *Choice:* the implementation accepts PE files and an explicit list of flat types, and refuses cabinets, installer packages, catalogs and packages.

> **GAP G77 (open, optional):** Which attributes does Windows need for driver catalogs (`OSAttr`, hardware ids), and in which form?
> Effect: catalogs from this document are for file integrity, not for installing drivers. Driver catalogs have to be created with another tool and can then be signed with part 1.
