# Windows Installer files (msi, msp, msm, mst)

**Status: complete.** SigningServer signs `.msi` files. Tested on one Windows build only; limits are listed at the end.
Filled gaps: G30, G31, G32, G33, G34, G82, G83, G84, G85. Open gaps: none.

## Scope

Signing, reading, replacing and removing the embedded signature of Windows Installer packages (`.msi`), patches (`.msp`), merge modules (`.msm`)
and transforms (`.mst`). The tables inside the database are out of scope: a signer treats streams as opaque bytes.
The PKCS#7 `SignedData`, certificates and algorithms are specified in [signature.md](signature.md), timestamps in [timestamp.md](timestamp.md).

*Derived* marks a statement that follows by calculation or logic from the statements named with it. *Choice* marks a decision of this project;
it has no source, needs none and is not a claim about Windows.

## Sources

All opened on 2026-12-25.

| Key | Class | Source | Version, licence |
|---|---|---|---|
| [MS-CFB] | S1 | [Compound File Binary File Format](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/53989ce4-7b05-4f8d-829b-d08d6148375b) ([PDF](https://winprotocoldocs-bhdugrdyduf5h2e4.b02.azurefd.net/MS-CFB/%5bMS-CFB%5d.pdf)) | revision 13.0, 2026-10-26. Open Specifications notice: copies for developing implementations are permitted |
| [CASEFOLD] | S2 | [Unicode CaseFolding 5.0.0](http://www.unicode.org/Public/5.0.0/ucd/CaseFolding.txt) | 2006-03-03, Unicode data file |
| [CFREADER] | S2 | [microsoft/compoundfilereader](https://github.com/microsoft/compoundfilereader/blob/4ddb0602600833bc925d76c0f0382ba88c1c9f60/src/include/compoundfilereader.h) | commit 4ddb060, MIT |
| [MSI-SIG] | S1 | [Digital Signatures and Windows Installer](https://learn.microsoft.com/en-us/windows/win32/msi/digital-signatures-and-windows-installer) | 2021-01-07 |
| [MSI-CAB] | S1 | [Digital Signatures and External Cabinet Files](https://learn.microsoft.com/en-us/windows/win32/msi/digital-signatures-and-external-cabinet-files) | 2021-01-07 |
| [MSI-FULL] | S1 | [Authoring a Fully Verified Signed Installation](https://learn.microsoft.com/en-us/windows/win32/msi/authoring-a-fully-verified-signed-installation) | 2021-01-07 |
| [T-SIG], [T-CERT], [T-PATCH], [T-MEDIA] | S1 | Tables [MsiDigitalSignature](https://learn.microsoft.com/en-us/windows/win32/msi/msidigitalsignature-table), [MsiDigitalCertificate](https://learn.microsoft.com/en-us/windows/win32/msi/msidigitalcertificate-table), [MsiPatchCertificate](https://learn.microsoft.com/en-us/windows/win32/msi/msipatchcertificate-table), [Media](https://learn.microsoft.com/en-us/windows/win32/msi/media-table) | 2021 |
| [MSICERT] | S1 | [Msicert.exe](https://learn.microsoft.com/en-us/windows/win32/msi/msicert-exe) | 2022-03-18 |
| [UAC] | S1 | [User Account Control (UAC) Patching](https://learn.microsoft.com/en-us/windows/win32/msi/user-account-control--uac--patching) | 2021-01-07 |
| [PATCH], [TRANSFORM], [STREAMS] | S1 | [Patch Packages](https://learn.microsoft.com/en-us/windows/win32/msi/patch-packages), [Embedded Transforms](https://learn.microsoft.com/en-us/windows/win32/msi/embedded-transforms), [OLE Limitations on Streams](https://learn.microsoft.com/en-us/windows/win32/msi/ole-limitations-on-streams) | 2021-01-07 |
| [SUMMARY] | S1 | [Summary Information Stream Property Set](https://learn.microsoft.com/en-us/windows/win32/msi/summary-information-stream-property-set) | 2021-01-07 |
| [GETSIG] | S1 | [MsiGetFileSignatureInformation](https://learn.microsoft.com/en-us/windows/win32/api/msi/nf-msi-msigetfilesignatureinformationa) | page metadata 2018-12-05 |
| [CREATESTREAM] | S1 | [IStorage::CreateStream](https://learn.microsoft.com/en-us/windows/win32/api/objidl/nf-objidl-istorage-createstream) | page metadata 2018-12-05 |
| [SDK] | S1 | `WinTrust.h`, `mssip.h` in [Microsoft.Windows.SDK.CPP 10.0.28000.3231](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP/10.0.28000.3231) | proprietary. Only names, numbers and restated facts are used |
| [ARCADE] | S2 | [dotnet/arcade OleStorageSecurityInfoProvider.cs](https://github.com/dotnet/arcade/blob/1b0bf138e804a844e1bfb062f8ea6f52106845d7/src/Microsoft.DotNet.SignCheckLibrary/Verification/OleStorageSecurityInfoProvider.cs) | commit 1b0bf138, MIT |
| [EXP-W] | EXP | Own experiments with files signed from this specification, with deliberate deviations, and by `signtool` 10.0.28000.3231; judged by `WinVerifyTrust` and `signtool verify` | Windows 11 build 26300.10253, 2026-12-26 |
| [MSIBUILDER] | supporting | [jkroepke/msi-builder MSISPEC-RESULTS.md](https://github.com/jkroepke/msi-builder/blob/5e1064b079a11e5bc06c71a5414fb1cfd5f6aaae/docs/spec/MSISPEC-RESULTS.md) | commit 5e1064b, Apache-2.0. Test results only; not used as a basis |
| [SIGNTOOL] | S1 | [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) | page metadata 2026-10-28 |
| [BLOG-SIG] | S3 | [Digital Signatures in Windows Installer](https://devblogs.microsoft.com/setup/digital-signatures-in-windows-installer/), Heath Stewart, Microsoft | 2006-08-18 |
| [BLOG-TYPE] | S3 | [Identifying Windows Installer File Types](https://devblogs.microsoft.com/setup/identifying-windows-installer-file-types/), same author | 2006-02-27 |

Supporting only, never the basis of a statement: [osslsigncode msi.c](https://github.com/mtrojnar/osslsigncode/blob/62d28e290417b56c556a5ef5f574c54b74549b09/msi.c),
[jsign msi](https://github.com/ebourg/jsign/tree/da6e998559bde00bdc1e53672ec3ce4af025b3a9/jsign-core/src/main/java/net/jsign/msi),
[relic msiverify.go](https://github.com/sassoftware/relic/blob/265decd3719d90d693665b63c13deeaec88016c7/lib/authenticode/msiverify.go),
[WiX, signing packages](https://docs.firegiant.com/wix/tools/signing/). The first three were not opened for this document; one remark about them comes from an earlier survey. The WiX page agrees with MSI-106 and with step 2 of the build order.

---

# Part 1: Compound file container

An installer file is a compound file: a small file system in a file, with *storages* (directories) and *streams* (files).
Section numbers below refer to [MS-CFB].

## Sectors

- **MSI-01** All integers and UTF-16 characters of the structure are little-endian. (2)
- **MSI-02** The file is divided into sectors of equal size `S`. The header occupies the first sector. Sector number `n` starts at file offset `(n + 1) * S`. (1.3, 2.3)
- **MSI-03** Version 3: `S` = 512. Version 4: `S` = 4096. (2.2)
- **MSI-04** Regular sector numbers are `0` to `0xFFFFFFF9`. Special values: `0xFFFFFFFC` DIFSECT, `0xFFFFFFFD` FATSECT, `0xFFFFFFFE` ENDOFCHAIN, `0xFFFFFFFF` FREESECT. (2.1)
- **MSI-05** A chain ends with ENDOFCHAIN, has no cycles, and shares no sector with another chain. Its length must match the size of its content. (2.1)

## Header

512 bytes at file offset 0. (2.2; offsets confirmed with the example in 3.1)

| Offset | Size | Field | Value to write, rule | Id |
|---|---|---|---|---|
| 0x00 | 8 | Signature | `D0 CF 11 E0 A1 B1 1A E1` | MSI-10 |
| 0x08 | 16 | Header CLSID | zero. This is not the class id of the package (MSI-45) | MSI-11 |
| 0x18 | 2 | Minor version | should be 0x003E | MSI-12 |
| 0x1A | 2 | Major version | 3 or 4 | MSI-13 |
| 0x1C | 2 | Byte order | 0xFFFE (bytes `FE FF`) | MSI-14 |
| 0x1E | 2 | Sector shift | 9 for version 3, 12 for version 4 | MSI-15 |
| 0x20 | 2 | Mini sector shift | 6 | MSI-16 |
| 0x22 | 6 | Reserved | zero | MSI-17 |
| 0x28 | 4 | Number of directory sectors | **must be 0 in version 3**; the count in version 4 | MSI-18 |
| 0x2C | 4 | Number of FAT sectors | count | MSI-19 |
| 0x30 | 4 | First directory sector | sector number | MSI-20 |
| 0x34 | 4 | Transaction signature number | zero if the writer does not implement transactions | MSI-21 |
| 0x38 | 4 | Mini stream cutoff | 0x00001000 | MSI-22 |
| 0x3C | 4 | First mini FAT sector | sector number, or ENDOFCHAIN if there is none | MSI-23 |
| 0x40 | 4 | Number of mini FAT sectors | count | MSI-24 |
| 0x44 | 4 | First DIFAT sector | sector number, or ENDOFCHAIN if there is none | MSI-25 |
| 0x48 | 4 | Number of DIFAT sectors | count | MSI-26 |
| 0x4C | 436 | DIFAT[0..108] | first 109 FAT sector numbers, unused ones FREESECT | MSI-27 |

- **MSI-28** In version 4, the 3584 bytes between the header and the end of the first sector must be zero. (2.2)

## FAT and DIFAT

- **MSI-30** The FAT is an array with one 32-bit entry per sector of the file. The entry holds the next sector of the chain or a special value. It is divided into FAT sectors of `E = S / 4` entries (128 or 1024). (2.3)
- **MSI-31** The FAT is not a chain. The DIFAT lists the FAT sectors in order: `DIFAT[i]` is the sector number of the FAT sector `i`. (2.5)
- **MSI-32** The first 109 DIFAT entries are in the header. Further ones are in DIFAT sectors: `E - 1` entries, then the number of the next DIFAT sector, ENDOFCHAIN in the last. (2.5)
- **MSI-33** In the FAT, sectors used by the FAT itself are marked FATSECT and DIFAT sectors DIFSECT. (2.3, 2.5)
- **MSI-34** Entries of the last FAT sector beyond the end of the file must be FREESECT. Unused DIFAT entries are FREESECT. (2.3; 2.1 and 3.1)
- **MSI-35** A writer produces a file of exactly `(number of sectors + 1) * S` bytes, including a complete last sector. (*Derived* from MSI-02)
- **MSI-36** Numbers of FAT sectors `F` and DIFAT sectors `D` for `N` other sectors: start with `F = D = 0` and repeat until nothing changes:
  `F = ceil((N + F + D) / E)`, `D = F <= 109 ? 0 : ceil((F - 109) / (E - 1))`. (*Derived* from MSI-30, MSI-32, MSI-33)
  Test values for version 3 (calculated): `N` = 100 → 1, 0; `N` = 13843 → 109, 0; `N` = 13844 → 110, 1; `N` = 20000 → 158, 1.

## Mini FAT and mini stream

- **MSI-37** A stream with fewer than 4096 bytes is stored in the mini stream, in mini sectors of 64 bytes. A stream with 4096 bytes or more is stored in regular sectors. The size alone decides. (2, 2.2, 2.6.3)
- **MSI-38** The mini stream is a regular chain. Its first sector and its size are stored in the root directory entry. Mini sector `n` starts at offset `n * 64` **of the mini stream**. (2.4, 2.6.2)
- **MSI-39** The mini FAT has one 32-bit entry per mini sector, with the same meaning as in the FAT, `E` entries per sector. Its sectors form a regular chain that starts at the header field of MSI-23. Unused entries are FREESECT. (2.4, 2.1, 3.4)
- **MSI-40** If no stream needs the mini stream, the first mini FAT sector and the start sector of the root entry can be ENDOFCHAIN. (2.4)
- **MSI-41** The unused rest of the last sector of a stream should be zero. (2.7)

- **MSI-47** The directory entry of a stream with 0 bytes contains ENDOFCHAIN as its start sector. ([EXP-W]: 1786 empty streams created with the Windows storage functions in files of version 3 and 4) A reader must not follow the start sector if the size is 0.
  ([CFREADER] reads nothing in this case.)

> **GAP G83 (filled, EXP):** MSI-47.

## Directory

- **MSI-42** The directory is an array of 128-byte entries in a regular chain. The index of an entry is its stream id; entry 0 is the root storage. 4 entries per sector in version 3, 32 in version 4. (2.6, 2.6.1)

| Offset | Size | Field | Root (type 5) | Storage (type 1) | Stream (type 2) | Free (type 0) |
|---|---|---|---|---|---|---|
| 0 | 64 | Name, UTF-16LE, zero-terminated | `Root Entry` | name | name | zero |
| 64 | 2 | Name length in bytes, with terminator, at most 64 | 22 | length | length | 0 |
| 66 | 1 | Object type | 5 | 1 | 2 | 0 |
| 67 | 1 | Color: 0 red, 1 black | any | color | color | 0 |
| 68 | 4 | Left sibling id | NOSTREAM | id or NOSTREAM | id or NOSTREAM | NOSTREAM |
| 72 | 4 | Right sibling id | NOSTREAM | id or NOSTREAM | id or NOSTREAM | NOSTREAM |
| 76 | 4 | Child id | top of its tree | top of its tree | **NOSTREAM** | NOSTREAM |
| 80 | 16 | CLSID | class id or zero | class id or zero | **zero** | zero |
| 96 | 4 | State bits | user flags | user flags | should be zero | zero |
| 100 | 8 | Creation time (FILETIME, UTC) | **zero** | time or zero | **zero** | zero |
| 108 | 8 | Modified time | may be set | time or zero | **zero** | zero |
| 116 | 4 | Start sector | start of the mini stream | **zero** | first sector or mini sector | zero |
| 120 | 8 | Size | size of the mini stream | **zero** | size in bytes | zero |

- **MSI-43** The table above. NOSTREAM is `0xFFFFFFFF`. Bold values are required by the specification for this type. (2.6.1 to 2.6.3; offsets are *derived* from the field sizes and match 3.3)
- **MSI-44** A name has at most 31 characters (UTF-16 code units) plus the terminator, and must not contain `/`, `\`, `:` or `!`. (2.6.1; [CREATESTREAM]) First characters 0x00 to 0x1F are reserved for OLE. ([CREATESTREAM])
- **MSI-45** The CLSID of the root entry identifies the type of an installer file: `{000C1084-0000-0000-C000-000000000046}` for `.msi`, `.msm` and `.pcp`, `{000C1086-...}` for `.msp`, `{000C1082-...}` for `.mst`. ([BLOG-TYPE])
  That each of the three formats has its own class id is also stated in [SUMMARY]. The author of [BLOG-TYPE] notes that the values could change.
- **MSI-46** Version 3: the size field must be at most `0x80000000`. Old writers left the upper 32 bits uninitialized: a reader must ignore them, a writer must set them to zero. Version 4 uses all 64 bits. (2.6.1, 2.6.3)

*Choice:* names are arrays of 16-bit code units for all operations. Never convert them to a .NET string comparison, never normalize them, never "repair" them. Windows Installer compresses table names into stream names
([STREAMS]), so unusual characters are normal.

## Sibling tree

- **MSI-50** The children of a storage form a binary search tree. The child id of the storage points to the top node, left and right sibling ids point to the subtrees. (2.6.4)
- **MSI-51** Order: first compare the name length field; the shorter name is smaller. If equal, compare the code units one by one as unsigned numbers after converting each to upper case. (2.6.4)
- **MSI-52** The conversion works on single code units, so surrogates are never converted. ([MS-CFB] 2.6.4) Windows Vista and later use Unicode 5.0 with exceptions listed in product behavior note 3. (5) As a table:
  start with the lines of [CASEFOLD] with status `C` or `S` and a 16-bit source. If only one source folds to a target, the target converts to this source. If several do, the target converts to its simple upper-case letter,
  and the other sources (for example U+212A, U+017F, U+00B5, U+03D0 and the title-case letters U+01C5, U+01C8, U+01CB, U+01F2) convert to themselves. Exceptions: U+03C2 → U+03A3, U+023A → U+2C65, U+023E → U+2C66, U+1FCC → U+1FC3, U+1FFC → U+1FF3;
  U+2C65, U+2C66, U+1FC3 and U+1FF3 convert to themselves. ([EXP-W]; all exceptions except the pair U+1FFC/U+1FF3 are also in [MS-CFB] 5)
- **MSI-53** Names must be unique within a storage under this comparison. (2.6.4)
- **MSI-54** No red node may have a red parent or child. The color of the root *storage* is irrelevant. (2.6.4)
- **MSI-55** It is valid to mark every node black. The tree is then a plain binary search tree without a balance requirement. (2.6.4)

> **GAP G84 (filled, EXP):** MSI-52. All 1767 characters of the folding table were created as stream names on Windows 11, in both orders. Which names exclude each other and the order of the 893 remaining names agree with the table in both files.
> Only the order relative to neighbours was tested, and only for these characters.

The order matters in practice: files whose tree treated U+00FF as its own upper case (instead of U+0178) made `signtool` crash or produce invalid signatures. ([EXP-W])

*Choice:* never re-sort existing children. The two signature names have 17 and 22 characters and start with U+0005. Only siblings of the same length that also start with U+0005 need a comparison beyond the first character (*derived* from MSI-51).

## Limits

- **MSI-56** Version 3: the file must not be larger than 2 GB. (2.9) *Choice:* reject a result above `0x7FFFFFFF` bytes, in both versions. Do not convert to version 4.
- **MSI-57** Version 4 beyond 2 GB: the *range lock sector*, the one that contains file offset `0x7FFFFFFF`, must be marked ENDOFCHAIN in the FAT and must not be used by any chain, for data or for structures. (2.8) This does not matter here because such files are rejected.
  Its sector number is `0x7FFFE`. (*Derived* from MSI-02, MSI-03)
- **MSI-58** A file has at least three sectors: header, FAT, directory. (2.9)

## Reading a file

*Choice* for the procedure; the rules follow from the statements named and from section 4.1 of [MS-CFB].

1. Check the header: MSI-10, MSI-13 to MSI-16, MSI-22. Reject other values.
2. Collect the FAT sectors from the DIFAT (MSI-31, MSI-32), then load the FAT. Stop after the number of sectors stated in the header and after the number of sectors that fit into the file.
3. Load the directory chain, the mini FAT chain and the mini stream chain. A chain that is longer than its table has a cycle.
4. Traverse the tree of each storage, starting at the root. Mark every visited stream id and fail on a second visit. Do not recurse on the siblings without a limit; a degenerate tree can be very deep.
5. For each stream read `ceil(size / S)` sectors, or `ceil(size / 64)` mini sectors. Fail if the chain is shorter. A longer chain is accepted, the rest is not used.
6. The last sector can be cut off, the missing part counts as zero. `signtool` signs such files as well. ([EXP-W])
7. Reject other sector numbers outside the file, sizes above the limits, name lengths that are odd, 0, 1 or above 64 for used entries.

## Changing a file

Names, tree order, metadata and stream bytes stay the same for everything except the signature.
Writing goes to a temporary file, which replaces the content of the original at the end (*Choice*).

The file is rewritten completely. This leaves no old data in free sectors, needs no free-space management and has one code path for all sizes.

1. **MSI-60** Keep the version of the input and with it `S`. (MSI-03)
2. **MSI-61** Copy the directory array entry by entry, with stream ids, names, types, colors, sibling and child ids, CLSID, state bits and times unchanged. Only start sectors, the root's mini stream size, and the entries touched by
   [changing the directory](#changing-the-directory) change. The existing order stays valid, so no comparison is needed for old entries. (*Derived* from MSI-42, MSI-50)
   Times of stream entries are copied even if they are not zero, because they are part of the extended digest (MSI-123).
3. **MSI-62** Build the mini stream: append each stream with 1 to 4095 bytes, pad to 64 bytes with zeros, and write its mini chain into the mini FAT. Root size = number of mini sectors × 64, as in the example of 3.3.1. (MSI-37 to MSI-41)
4. **MSI-63** Count the sectors: large streams, mini stream, mini FAT, directory. Calculate `F` and `D` with MSI-36.
5. **MSI-64** Assign sector numbers. Any order is allowed (2.1). *Choice:* large streams in stream id order, mini stream, mini FAT, directory, DIFAT, FAT, each contiguous. The FAT is always at the end because of MSI-134.
6. **MSI-66** Write the header (MSI-10 to MSI-28), FAT (MSI-33, MSI-34), DIFAT (MSI-32), directory, mini FAT and data. Fill the last directory sector with free entries (MSI-43) and the last sector of each stream with zeros (MSI-41).
   In version 4 update the number of directory sectors (MSI-18).

### Changing the directory

Only the root storage changes. (*Choice* for the procedure)

1. **MSI-80** A new stream gets a free entry of type 2: name, length in bytes with terminator, no children, start sector and size; CLSID, state bits and times zero. (MSI-43) If all entries are used, the directory grows.
2. **MSI-81** Read the children of the root by walking its tree in order. Insert the new stream in front of the first child that is greater under MSI-51. An existing stream with the same name is removed before. (MSI-50, MSI-53)
3. **MSI-82** Build the tree of the root again from this list: the middle child becomes the top, the halves its subtrees, and all nodes are black. The order of the existing children does not change, and no rotation is needed. (*Derived* from MSI-50, MSI-54, MSI-55)
4. **MSI-87** The entry of a removed stream is reset to the free form: all zero except the three ids, which are NOSTREAM. (2.6.3)

---

# Part 2: Signature

## What Windows Installer documents

- **MSI-100** Packages, transforms, patches, merge modules and external cabinets can be signed. ([MSI-SIG])
- **MSI-101** The signature of a package is stored in the stream `\005DigitalSignature` of the package. The first character has the code 5. The author found it in signed files with a tool. ([BLOG-SIG])
  The name has 17 characters; the name length field is 36. (*Derived*, MSI-43)
- **MSI-102** When it installs a package that contains a signature, Windows Installer checks that the package was not changed. ([BLOG-SIG])
- **MSI-103** Any later change of the package invalidates the signature. Documented case: an administrative installation adds a stream (AdminProperties) and therefore removes the signature. Applying a patch to an
  administrative image removes it as well. The package can be signed again. ([MSI-SIG])

### External cabinets

- **MSI-105** A cabinet is external if its name in the `Cabinet` column of the `Media` table does not start with `#`. With `#`, the cabinet is a stream inside the database. ([T-MEDIA], [MSI-CAB])
- **MSI-106** The installer cannot check signatures of internal cabinets. It checks external ones only if they are listed in the tables `MsiDigitalSignature` and `MsiDigitalCertificate`. ([MSI-CAB])
- **MSI-107** For a listed external cabinet it verifies the signature before opening the file and compares it with the authored values. A mismatch makes the installation fail. ([MSI-CAB])
- **MSI-108** `MsiDigitalSignature` names the object (table `Media` and the key of the row), the certificate and optionally a hash. Without it, only the certificate is compared. ([T-SIG]) The value for the column `Hash` comes from `MsiGetFileSignatureInformation`. ([T-SIG])
  For a signed cabinet this function returns the signature value (`encryptedDigest`, 256 bytes for RSA-2048), not a digest of the file. ([EXP-W]; [MSIBUILDER] reports the same, and that an installation with the file digest in this column fails.)
  So signing the cabinet again always requires a change of this column. (*Derived*)
- **MSI-109** `MsiDigitalCertificate` stores the encoded certificate. ([T-CERT]) `msicert -d <msi> -m <disk id> -c <cab> [-h]` fills both tables; `-h` adds the digest. The cabinet must be signed before. ([MSICERT])

### Patches and transforms

- **MSI-110** A patch is a compound file with a summary information stream, transforms as sub-storages and a cabinet stream. It has no database like a package. ([PATCH]) So a signer must handle nested storages. (*Derived*)
- **MSI-111** Users without administrator rights can install a patch if it is signed with a certificate that is listed in the `MsiPatchCertificate` table of the installed product, and further conditions are met. The certificate may have expired, but not
  been revoked. The table can be changed by earlier patches. ([UAC], [T-PATCH])
- **MSI-112** Transforms can be separate files or be embedded in a storage of the package. ([TRANSFORM]) An embedded transform is part of the package, so it must be embedded before signing. (*Derived* from MSI-103)
- **MSI-113** That transforms can be signed is documented (MSI-100). No source was found that says when a signature of a separate transform is checked.

### Order in a build

Each step changes the input of the next one, so the order is fixed. (*Derived* from the statements named)

1. Sign the files to be installed. Their bytes are stored in the cabinets, and hashes of unversioned files can be stored in the table [MsiFileHash](https://learn.microsoft.com/en-us/windows/win32/msi/msifilehash-table).
2. Build the cabinets. Sign the external ones. Internal ones need no own signature (MSI-106).
3. Build the database; embed internal cabinets and transforms; add the certificates for future patches (`MsiPatchCertificate`); then enter the signatures of external cabinets (MSI-108, MSI-109).
4. Sign the package. This is the last change to the file (MSI-103).

For an installation that is covered completely by signatures, Microsoft asks for: internal cabinets, or signed external ones with both tables; only custom actions that are stored in or installed by the package; a signed package; and the
`MsiPatchCertificate` table. ([MSI-FULL])

## Detecting and reading a signature

- **MSI-114** Windows treats a compound file as an installer file if the class id of its root storage is `{000C1080-0000-0000-C000-000000000046}` to `{000C1086-0000-0000-C000-000000000046}`. The file extension plays no role.
  ([EXP-W]: all 256 values of the lowest byte and one changed bit in each other byte were tested without an installer extension; other class ids give `TRUST_E_SUBJECT_FORM_UNKNOWN`)

> **GAP G85 (filled, EXP):** MSI-114.

*Choice:* accept the same class ids as Windows and reject everything else.

1. **MSI-115** Open the compound file and look in the root storage for a stream with the name of MSI-101. Its absence means "not signed". (MSI-101)
2. **MSI-117** The stream contains the DER encoding of the PKCS#7 `ContentInfo` and nothing else, without padding. ([ARCADE] decodes the complete stream as the message; [EXP-W]: message lengths 1528 to 1562, always equal to the size of the stream;
   the same in five public packages)
3. **MSI-118** A verifier on Windows ignores bytes behind the message. ([EXP-W]) *Choice:* a reader accepts and reports them.

   > **GAP G30 (filled, S2 and EXP):** MSI-117, MSI-118.
4. *Choice:* the package counts as signed if the file ends exactly with its last sector (MSI-133), its header is consistent (MSI-136), the content digest is right, and with version 2 also the extended stream. This gives the same answer as Windows for changed files. ([EXP-W])
5. Parse the message with [signature.md](signature.md) and read the provider version of the signed content (MSI-131). It decides whether the extended stream is checked (MSI-127).

## Digest calculation

All statements of this section: [EXP-W], evidence below. `H` is the digest algorithm of the signature. Integers are little-endian.

### Order of names

**MSI-120** Children of a storage, streams and sub-storages together, are processed in ascending order of their names. Names are compared as byte strings in UTF-16LE **without** terminator, as unsigned bytes. A name that is the beginning of
another one comes first. Upper and lower case are different.

This is not the order of the sibling tree (MSI-51), and it is not the order of UTF-16 code units: U+0100 (`00 01`) comes before U+0041 (`41 00`). In C#: `MemoryMarshal.AsBytes(name.AsSpan())` and `SequenceCompareTo` on a little-endian machine.

### Extended stream

`\005MsiDigitalSignatureEx` contains a digest of the metadata, which the content digest does not protect.

- **MSI-121** The content of the stream is `H(M(root))`, with the length of the digest: 20, 32, 48 or 64 bytes.
- **MSI-122** `M(root)` = class id (16 bytes as stored in the directory) ‖ state bits (4 bytes) ‖ `M` of each child of the root in the order of MSI-120. The two signature streams `\005DigitalSignature` and `\005MsiDigitalSignatureEx` of the root are left out.
  Name and times of the root are not included.
- **MSI-123** `M(stream)` = name (UTF-16LE without terminator) ‖ size (8 bytes) ‖ creation time (8 bytes) ‖ modified time (8 bytes), as stored in the directory. The times are normally zero (MSI-43). Class id and state bits of a stream are not included.
- **MSI-124** `M(storage)` = name (UTF-16LE without terminator) ‖ class id (16) ‖ state bits (4) ‖ creation time (8) ‖ modified time (8) ‖ `M` of each child in the order of MSI-120. In sub-storages, all streams are included, also those with the names of the signature streams.

> **GAP G33 (filled, EXP):** MSI-121 to MSI-124, MSI-126 to MSI-128.

### Content digest

- **MSI-125** The content digest is `H(C(root))`. For a storage `s`: `C(s)` = for each child in the order of MSI-120 the complete content of a stream, or `C(child)` of a sub-storage; then the class id of `s` (16 bytes as stored in the directory).
  A stream is included without name or size; a stream with 0 bytes adds nothing.
- **MSI-126** In the root, `\005DigitalSignature` is left out. `\005MsiDigitalSignatureEx`, if it exists, is included at its **sorted place** like every other stream. In sub-storages nothing is left out.

> **GAP G31 (filled, EXP):** MSI-120, MSI-125, MSI-126.
>
> **GAP G32 (filled, EXP):** the content digest includes the class id of every storage, after its children (MSI-125). State bits, times and names are only in the extended stream (MSI-122 to MSI-124). Never included: times of the root, state bits and class ids of streams.

### Which form to write

- **MSI-127** If the provider version in the signed content is 2 or higher, Windows requires the extended stream and checks its content. If the version is 0 or 1, the stream is not required, and if it exists its content is not checked against the metadata; it is then an ordinary
  part of the content digest. ([EXP-W])
- **MSI-128** `signtool` always writes version 2 with the extended stream. ([EXP-W], for SHA-1, SHA-256 and SHA-384) The five public packages have the same form. ([EXP-W])

*Choice:* write version 2 with the extended stream. Version 1 without it is accepted by Windows, but protects neither names nor state bits and times.

Evidence for MSI-120 to MSI-126:

- 80 signatures by `signtool` over 40 random files, all predicted correctly: names with common beginnings, upper and lower case, U+00FF, U+0100, U+3801 and U+0005; sizes 0 to 40000; sub-storages in up to 3 levels; class ids, state bits and times that are not zero;
  streams with signature names in sub-storages; files of version 3 and 4. 25 wrong variants (other orders, class id before the content, extended stream first or last, storages after streams, other fields) fail for some or all files. ([EXP-W])
- single changes in signed files ([EXP-W]), five public packages by Microsoft ([EXP-W])
- files signed from this specification accepted by Windows, 11 wrong variants rejected with `TRUST_E_BAD_DIGEST` ([EXP-W])

### Worked example

A small package, SHA-256. Root: streams `a` ("content of a"), `\005A` ("before the extended stream") and a storage `S` with class id `00 01 .. 0F`, state 3, both times `00 AA 00 00 00 00 DC 01`; in `S` the streams `i` ("inner") and `\005DigitalSignature` ("x").

| Input of the extended stream | Bytes |
|---|---|
| root: class id, state | `84 10 0C 00 00 00 00 00 C0 00 00 00 00 00 00 46`, `00 00 00 00` |
| `\005A`: name, size, times | `05 00 41 00`, `1A 00 00 00 00 00 00 00`, 16 × `00` |
| `S`: name, class id, state, times | `53 00`, `00 01 02 .. 0F`, `03 00 00 00`, 2 × `00 AA 00 00 00 00 DC 01` |
| `S/\005DigitalSignature`: name, size, times | `05 00 44 00 .. 65 00`, `01 00 00 00 00 00 00 00`, 16 × `00` |
| `S/i`: name, size, times | `69 00`, `05 00 00 00 00 00 00 00`, 16 × `00` |
| `a`: name, size, times | `61 00`, `0C 00 00 00 00 00 00 00`, 16 × `00` |

SHA-256: `2621B73C28E912B70C84A9747EA9F630F8CA32DDEC591C613F586B23BF011597`.

Content digest input: "before the extended stream" ‖ the 32 bytes above ‖ "x" ‖ "inner" ‖ class id of `S` ‖ "content of a" ‖ class id of the root.
SHA-256: `C581D41FBC435E4CAF79A0AE624CF028ACDCEB214CF1422FB29B1CA8C26C28A7`.

## Signed content

The outer structures are those of [signature.md](signature.md).

- **MSI-130** `data.type` is `1.3.6.1.4.1.311.2.1.30` (`SPC_SIGINFO_OBJID`, name and fields in [SDK] `WinTrust.h`), with the encoding that is also used for scripts and app packages: a SEQUENCE of version, GUID and five numbers. ([EXP-W])
- **MSI-131** Values for all installer files, whatever the class id: version 2, GUID `{000C10F1-0000-0000-C000-000000000046}`, five zeros. Complete `data.value`:

  ```text
  30 24
     02 01 02
     04 10 F1 10 0C 00 00 00 00 00 C0 00 00 00 00 00 00 46
     02 01 00  02 01 00  02 01 00  02 01 00  02 01 00
  ```
  ([EXP-W])
- **MSI-132** The verifier did not check the type identifier, the GUID or the five numbers; only the version has an effect (MSI-127). ([EXP-W])

> **GAP G34 (filled, EXP):** MSI-130 to MSI-132.

Third-party signers are reported to write version 1. This fits a signature without the extended stream.

## Files that Windows does not verify

Found in the experiments. These are properties of the tested build; files that Windows itself created and signed are affected as well.

- **MSI-133** The file must end exactly with its last sector. One appended byte or one missing byte gives `TRUST_E_BAD_DIGEST`. ([EXP-W])
- **MSI-134** The last sector of the file must not be free, and it must not be the only sector of its chain. Otherwise verification fails with `TRUST_E_BAD_DIGEST`, although the digest is correct. A FAT sector as the last sector is accepted.
  ([EXP-W]) This matters most in version 4, where one sector holds 4096 bytes: a stream or signature of exactly 4096 bytes, or a mini stream of one sector, at the end of the file. Files created with the Windows storage functions
  and signed with `signtool` fail in the same way.
- **MSI-135** A storage without any child: `signtool` crashes or writes a signature without content, and an own signature is rejected. ([EXP-W])
- **MSI-136** The numbers of directory and FAT sectors in the header have to be right (`TRUST_E_SUBJECT_FORM_UNKNOWN`), and in version 4 the unused rest of the header sector has to be zero (`TRUST_E_BAD_DIGEST`). ([EXP-W])

*Choice:* the writer always places the FAT sectors at the end of the file. This was accepted in both versions and for all tested contents, also for version 4 files for which `signtool` writes invalid signatures. ([EXP-W]) Reject packages with an empty storage.

## Writing the signature

1. Reject the file if it fails the checks below. Remove `\005DigitalSignature` and `\005MsiDigitalSignatureEx` from the root storage in memory.
2. Calculate the extended digest (MSI-122) and add the extended stream to the root. (MSI-121)
3. Calculate the content digest (MSI-125) with the extended stream at its place. (MSI-126)
4. Build the signed content (MSI-131) and create the message with [signature.md](signature.md); add the timestamp with [timestamp.md](timestamp.md).
5. **MSI-140** Add the stream of MSI-101 with the message as content to the root. (MSI-117) Both new streams have class id, state bits and times zero. (MSI-43)
6. Write the file as described in [Changing a file](#changing-a-file) and observe MSI-133 and MSI-134. The container layout is not part of the digest: rewriting signed files in version 3 or 4 and with another sector order kept them valid. ([EXP-W])


### Second signature

- **MSI-141** Installer files hold one signature. `signtool sign /as` refuses: "Multiple signature support is not implemented for this filetype". Signing again without `/as` replaces the signature. ([EXP-W])

> **GAP G82 (filled, EXP):** installer files: no. Cabinets: yes, see [cabinet.md](cabinet.md#second-signature).

## Removing the signature

- **MSI-145** Delete both signature streams from the root storage. (*Derived* from MSI-115, MSI-126) Streams with these names in sub-storages are content and stay.
- **MSI-146** `signtool remove /s` does not support installer files. ([EXP-W])

## Validation and error cases

All rows are a *Choice* based on the statements named, in addition to [Reading a file](#reading-a-file).

| Case | Handling | Based on |
|---|---|---|
| Version other than 3 or 4, wrong shifts, wrong cutoff | reject | MSI-13 to MSI-16, MSI-22 |
| Version 3 with non-zero upper half of a size | ignore the upper half when reading and in the digest input, write zero | MSI-46 |
| Version 3 with a non-zero number of directory sectors | accept, write zero | MSI-18 |
| Unknown root class id | reject | MSI-114 |
| Damaged order of names, or two equal names | not checked, the order is kept as it is | MSI-51, MSI-53 |
| Storage without children | reject | MSI-135 |
| Stream entries with non-zero class id, state bits or times | keep as they are; the times are part of the extended digest | MSI-43, MSI-123 |
| Result above 2 GB | reject | MSI-56 |
| Data behind the last sector, or a last sector that is cut off | accept when signing, the new file is complete; such a file does not count as signed | MSI-133 |

## How to verify the result on Windows

1. `signtool verify /pa /v file.msi` checks the embedded signature with the default Authenticode policy. ([SIGNTOOL])
2. `MsiGetFileSignatureInformation` with the flag `MSI_INVALID_HASH_IS_FATAL` returns the certificate, or `TRUST_E_NOSIGNATURE` or `TRUST_E_BAD_DIGEST`. Without the flag, a wrong digest is not reported if only the certificate is requested. ([GETSIG])
3. Open the package with the Windows Installer automation interface and compare all tables and streams with the original. Done for five packages, among them OpenSSH and a package with 87 tables. ([EXP-W])
4. For a patch, test the installation as a standard user with `MsiPatchCertificate` (MSI-111).
5. Negative tests: change one byte of a stream, one name, one state bit of a storage; the verification must fail each time.

## Contradictions in the sources

| Topic | Finding | Used here |
|---|---|---|
| Size without DIFAT sectors | [MS-CFB] 2.5 gives the formula (1 + 109 × 128) × 512 and the result 6.875 MB. The formula gives 7,143,936 bytes, which is about 6.81 MB | the count of FAT sectors, never the file size |
| Minimum file size | 2.3 requires at least `(N + 1) * S` bytes if `FAT[N]` is used. By the offset formula of the same section, sector `N` ends at `(N + 2) * S` | MSI-35 |
| Stream size in version 3 | 2.6.1 allows up to 2 GB inclusive, 2.9 requires less than 2 GB | less than 2 GB |
| Range lock sector | 2.8 names the offsets 0x7FFFFF00 to 0x7FFFFFFF, 2.1 the sector that covers 0x7FFFFFFF. A sector is larger than that range | the whole sector |
| Case conversion | 2.6.4 asks for upper case and refers to a table for folding to lower case | G84 |
| Root color | 2.6.4 says "always black" and then that the color is irrelevant | accept both, keep the input |
| Name length | 2.6.1 counts 32 "code points" in a 64-byte field. These are code units | code units |
| Hash of an external cabinet | [T-SIG] says that the column holds the hash of the object. The function that it names for getting the value returns the RSA signature value ([EXP-W]) | MSI-108 |
| Provider version | supporting tools: 1. [EXP-W] and public Microsoft packages: 2 | 2 (MSI-131) |

## Gaps

| Id | State |
|---|---|
| G30 | filled (S2, EXP) |
| G31 | filled (EXP) |
| G32 | filled (EXP) |
| G33 | filled (EXP), not required with version 1 |
| G34 | filled (EXP) |
| G82 | filled (EXP): one signature only |
| G83 | filled (EXP) |
| G84 | filled (EXP) for the characters of Unicode 5.0 |
| G85 | filled (EXP) |

Limits of the evidence: all EXP statements about acceptance hold for Windows 11 build 26300.10253 with `msisip.dll` 5.0.26100.9818 and `coml2.dll` 10.0.26100.10248, and `signtool` 10.0.28000.3231. Older versions were not tested. Patches and transforms were tested as compound files with
their class id and with sub-storages, not with real patch or transform files. No signed package was installed with `msiexec`. Files above 10 MB and the range lock sector were not tested.
