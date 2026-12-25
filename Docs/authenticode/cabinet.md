# Cabinet files (cab)

**Status: complete.** Tested on one Windows build only.
Filled gaps: G10, G11, G12, G13, G80, G81, G82. Open gaps: none.

## Scope

Signing, reading, replacing and removing the embedded signature of a cabinet file (`.cab`). Compression, creating cabinets and extracting
files are out of scope: a signer treats file entries and data blocks as opaque bytes.
The PKCS#7 `SignedData`, certificates and algorithms are specified in [signature.md](signature.md), timestamps in [timestamp.md](timestamp.md).

Conventions: all numbers are little-endian (CAB-02). "File offset" counts from the first byte of the cabinet. `+=` means that a field is
read, changed and written back. *Derived* marks a statement that follows by calculation from the statements named with it.
*Choice* marks a decision of this project; it has no source, needs none and is not a claim about Windows.

## Sources

All opened on 2026-12-25.

| Key | Class | Source | Version, licence |
|---|---|---|---|
| [MS-CAB] | S1 | [Cabinet File Format, PDF](https://download.microsoft.com/download/4/d/a/4da14f27-b4ef-4170-a6e6-5b1ef85b1baa/%5Bms-cab%5D.pdf) | v20110304. Microsoft copyright, specification document |
| [CABSDK] | S1 | [Microsoft Cabinet SDK](https://learn.microsoft.com/en-us/previous-versions/bb417343(v=msdn.10)) (format, FCI/FDI, MakeCAB) | 1996-1997. Microsoft copyright |
| [SDK] | S1 | `WinTrust.h`, `mssip.h`, `fdi.h` in [Microsoft.Windows.SDK.CPP 10.0.28000.3231](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP/10.0.28000.3231) | proprietary. Only names, numbers and restated facts are used |
| [CCAB] | S1 | [CCAB structure](https://learn.microsoft.com/en-us/windows/win32/api/fci/ns-fci-ccab) | page dated 2024-02-22 |
| [SIPGET], [SIPPUT] | S1 | [CryptSIPGetSignedDataMsg](https://learn.microsoft.com/en-us/windows/win32/api/mssip/nf-mssip-cryptsipgetsigneddatamsg), [CryptSIPPutSignedDataMsg](https://learn.microsoft.com/en-us/windows/win32/api/mssip/nf-mssip-cryptsipputsigneddatamsg) | pages dated 2021-10-13, 2024-02-22 |
| [SIGNTOOL] | S1 | [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) | page metadata 2026-10-28 |
| [PATENT] | S1 | [US 6,367,012 B1](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/6367012), assignee Microsoft, filed 1996-12-06 | patent, scanned pages |
| [ARCADE] | S2 | [dotnet/arcade CabSecurityInfoProvider.cs](https://github.com/dotnet/arcade/blob/1b0bf138e804a844e1bfb062f8ea6f52106845d7/src/Microsoft.DotNet.SignCheckLibrary/Verification/CabSecurityInfoProvider.cs) and [its tests](https://github.com/dotnet/arcade/blob/1b0bf138e804a844e1bfb062f8ea6f52106845d7/src/Microsoft.DotNet.SignCheckLibrary.Tests/CabSecurityInfoProviderTests.cs) | commit 1b0bf138, MIT |
| [EXP-W] | EXP | Own experiments with files signed from this specification, with deliberate deviations, and by `signtool` 10.0.28000.3231; judged by `WinVerifyTrust` and `signtool verify` | Windows 11 build 26300.10253, 2026-12-26 |
| [BLOG] | S3 | [Digital Signatures in Windows Installer](https://devblogs.microsoft.com/setup/digital-signatures-in-windows-installer/), Heath Stewart, Microsoft | 2006-08-18 |

Supporting only, never the basis of a statement: [osslsigncode cab.c](https://github.com/mtrojnar/osslsigncode/blob/62d28e290417b56c556a5ef5f574c54b74549b09/cab.c),
[jsign mscab](https://github.com/ebourg/jsign/tree/da6e998559bde00bdc1e53672ec3ce4af025b3a9/jsign-core/src/main/java/net/jsign/mscab),
[relic cabfile](https://github.com/sassoftware/relic/tree/265decd3719d90d693665b63c13deeaec88016c7/lib/cabfile).
They were not opened for this document. They can serve as a cross-check.

## File layout

### Overall

- **CAB-01** A cabinet consists of a header (`CFHEADER`), folder entries (`CFFOLDER`), file entries (`CFFILE`) and data blocks (`CFDATA`). ([MS-CAB] 1.3)
- **CAB-02** All multi-byte integers are little-endian. Fields follow each other without padding or alignment. ([MS-CAB] 2)
- **CAB-03** The first `CFFOLDER` follows the header directly. The other folder entries follow it without a gap. ([MS-CAB] 2.2; [CABSDK] CFFOLDER)
- **CAB-04** The first `CFFILE` is at file offset `coffFiles`; the entries are contiguous. ([MS-CAB] 2.3; [CABSDK] CFFILE)
- **CAB-05** The first `CFDATA` of a folder is at file offset `coffCabStart` of that folder; the blocks of a folder are contiguous. ([MS-CAB] 2.2, 2.4)
- **CAB-06** Only in what [CABSDK] calls a *standard* cabinet do the file entries follow the last folder entry directly, and the data blocks of all folders
  follow each other in folder order. Do not rely on it: always use `coffFiles` and `coffCabStart`. ([CABSDK] CFFILE, CFDATA)

### CFHEADER

Fixed part, 36 bytes. ([MS-CAB] 2.1 and the annotated example in section 3; offsets confirmed there)

| Offset | Size | Field | Rule | Id |
|---|---|---|---|---|
| 0 | 4 | `signature` | `4D 53 43 46` ("MSCF") | CAB-10 |
| 4 | 4 | `reserved1` | must be 0 | CAB-11 |
| 8 | 4 | `cbCabinet` | total size of the cabinet in bytes | CAB-12 |
| 12 | 4 | `reserved2` | must be 0 | CAB-13 |
| 16 | 4 | `coffFiles` | file offset of the first `CFFILE` | CAB-14 |
| 20 | 4 | `reserved3` | must be 0 | CAB-15 |
| 24 | 1 | `versionMinor` | must be 3 | CAB-16 |
| 25 | 1 | `versionMajor` | must be 1 | CAB-17 |
| 26 | 2 | `cFolders` | number of `CFFOLDER` entries | CAB-18 |
| 28 | 2 | `cFiles` | number of `CFFILE` entries | CAB-19 |
| 30 | 2 | `flags` | see below | CAB-20 |
| 32 | 2 | `setID` | same value in all cabinets of a set, no meaning otherwise | CAB-21 |
| 34 | 2 | `iCabinet` | number of the cabinet in its set, first one is 0 | CAB-22 |

`flags` ([MS-CAB] 2.1):

- **CAB-23** `0x0001` (`cfhdrPREV_CABINET`): not the first cabinet of a set. `szCabinetPrev` and `szDiskPrev` are present.
- **CAB-24** `0x0002` (`cfhdrNEXT_CABINET`): not the last cabinet of a set. `szCabinetNext` and `szDiskNext` are present.
- **CAB-25** `0x0004` (`cfhdrRESERVE_PRESENT`): `cbCFHeader`, `cbCFFolder` and `cbCFData` are present.
- **CAB-26** Other bits should be 0 and must be ignored by a reader. *Choice:* a signer writes them back unchanged.

Optional part, directly after offset 36, in this order. ([MS-CAB] 2.1; order: [CABSDK] CFHEADER)

| Size | Field | Present if | Rule | Id |
|---|---|---|---|---|
| 2 | `cbCFHeader` | reserve flag | size of the header's `abReserve`, 0 to 60,000 | CAB-30 |
| 1 | `cbCFFolder` | reserve flag | size of `abReserve` in **each** `CFFOLDER`, 0 to 255 | CAB-31 |
| 1 | `cbCFData` | reserve flag | size of `abReserve` in **each** `CFDATA`, 0 to 255 | CAB-32 |
| `cbCFHeader` | `abReserve` | reserve flag and `cbCFHeader` > 0 | per-cabinet application data | CAB-33 |
| variable | `szCabinetPrev` | flag `0x0001` | zero-terminated, up to 255 bytes plus the zero byte | CAB-34 |
| variable | `szDiskPrev` | flag `0x0001` | same limits | CAB-35 |
| variable | `szCabinetNext` | flag `0x0002` | same limits | CAB-36 |
| variable | `szDiskNext` | flag `0x0002` | same limits | CAB-37 |

- **CAB-38** Without the reserve flag, all three sizes count as 0. ([MS-CAB] 2.1)
- **CAB-39** With the reserve flag, `cbCFHeader` is at file offset 36, `cbCFFolder` at 38, `cbCFData` at 39 and `abReserve` at 40. (*Derived* from CAB-02, CAB-22, CAB-30 to CAB-33)
- **CAB-40** Header size `H = 36 + (reserve flag ? 4 + cbCFHeader : 0) + total length of the present strings, each with its zero byte`. The first `CFFOLDER` is at `H`.
  (*Derived* from CAB-03 and the tables above)

[CABSDK] once states that `cbCFData` is absent if the flag **is set**. This contradicts its own definition of the flag and [MS-CAB]; it is a misprint.

### CFFOLDER

Size `8 + cbCFFolder`. ([MS-CAB] 2.2 and 3)

| Offset | Size | Field | Rule | Id |
|---|---|---|---|---|
| 0 | 4 | `coffCabStart` | **file offset** of the first `CFDATA` of the folder | CAB-45 |
| 4 | 2 | `cCFData` | number of data blocks of this folder in this cabinet | CAB-46 |
| 6 | 2 | `typeCompress` | compression method; opaque for a signer | CAB-47 |
| 8 | `cbCFFolder` | `abReserve` | per-folder application data | CAB-48 |

### CFFILE

- **CAB-50** 16 fixed bytes followed by a zero-terminated name of up to 256 bytes plus the zero byte. Fixed part: `cbFile` (4), `uoffFolderStart` (4), `iFolder` (2), `date` (2),
  `time` (2), `attribs` (2). ([MS-CAB] 2.3, 3)
- **CAB-51** `uoffFolderStart` is an offset in the *uncompressed* data of the folder, not a file offset. ([MS-CAB] 2.3) It does not change when the header grows. (*Derived*)
- **CAB-52** A file entry contains no file offset. A signer copies all entries byte for byte. (*Derived* from CAB-50, CAB-51)

### CFDATA

Size `8 + cbCFData + cbData`. ([MS-CAB] 2.4 and 3)

| Offset | Size | Field | Rule | Id |
|---|---|---|---|---|
| 0 | 4 | `csum` | checksum, or 0 if not supplied | CAB-55 |
| 4 | 2 | `cbData` | number of compressed bytes in this block | CAB-56 |
| 6 | 2 | `cbUncomp` | number of uncompressed bytes; 0 if the block continues in the next cabinet | CAB-57 |
| 8 | `cbCFData` | `abReserve` | per-block application data | CAB-58 |
| 8 + `cbCFData` | `cbData` | `ab` | compressed data | CAB-59 |

### Checksum

- **CAB-60** `csum` covers its own block only, from `cbData` to the last byte of `ab`. No checksum covers the header, the folder entries or the file entries. ([MS-CAB] 2.4)
- **CAB-61** Therefore signing does not change any checksum, as long as data blocks are copied unchanged. A signer neither recomputes nor verifies `csum`. (*Derived* from CAB-60)
- **CAB-62** Algorithm, for tests only: XOR of the little-endian 32-bit words. One to three remaining bytes form one more word in which the **last** byte is the least significant one.
  First run it over `ab`, then continue with that result as the start value over the header bytes from `cbData`. ([MS-CAB] 3.1; [CABSDK] Checksum Method)
  The example in [MS-CAB] 3 gives `0x30A65ABD`; this was recomputed for this document. It has no block reserve. For blocks with `cbCFData` > 0 the text (whole range from
  `cbData`) and the sample code (`sizeof(CFDATA)`) do not clearly say whether `abReserve` is included. This has no effect on a signer (CAB-61).

### Limits

- **CAB-65** Maximum cabinet size `0x7FFFFFFF` bytes; at most `0xFFFF` files and `0xFFFF` folders. ([MS-CAB] 1.3)
- **CAB-66** Maximum header reserve 60,000 bytes. ([MS-CAB] 2.1; [CCAB])
- **CAB-67** A comment in `WinTrust.h` says that the header bytes of a signed PE, CAB or other file must be shorter than a configurable limit, by default `0x00A00000` (10,485,760) bytes.
  ([SDK] `WINTRUST_MAX_HEADER_BYTES_TO_MAP_DEFAULT`) The header does not say what counts as header bytes of a cabinet. *Choice:* not checked.

### Growing the header

The operation that every variant of signing needs if the reserve area is missing or too small. Everything here is *derived* from the statements named.

Input: wanted reserve size `n` (0 to 60,000), old reserve size `m` (`cbCFHeader`, or 0). The same steps shrink a reserve; `d` is negative then.

1. **CAB-70** Growth: `d = n - m` if the reserve flag is set; otherwise `d = 4 + n`. (CAB-30 to CAB-33, CAB-38)
2. **CAB-71** If the reserve flag was not set: set it and write `cbCFFolder = 0` and `cbCFData = 0`. With these zeros no folder entry and no data block changes its size. (CAB-25, CAB-31, CAB-32)
   If the flag was set: keep `cbCFFolder` and `cbCFData`.
3. **CAB-72** Write `cbCFHeader = n`, the new reserve content, then the unchanged strings, then everything that followed the old header.
4. **CAB-73** `cbCabinet += d` (CAB-12), `coffFiles += d` (CAB-14), and `coffCabStart += d` in **every** `CFFOLDER` (CAB-45). These are the only file offsets in the format.
5. **CAB-74** Fail before writing if the new `cbCabinet` would exceed `0x7FFFFFFF`. (CAB-65) Use 64-bit arithmetic.
6. Unchanged: `uoffFolderStart` (CAB-51), `csum` (CAB-61), `cFolders`, `cFiles`, `setID`, `iCabinet`, strings.

This keeps cabinets with gaps between the parts (CAB-06) readable as well, because all offsets point behind the header and move by the same distance. They cannot be signed, see CAB-104.

Test vector (calculated from the example in [MS-CAB] 3, 253 bytes, no reserve, one folder; `n = 100` is arbitrary, it is not the size used for signatures):
`d = 104`, `flags = 0x0004`, `cbCabinet = 0x165`, `coffFiles = 0x94`, folder entry at `0x8C`, `coffCabStart = 0xC6`, `csum` still `0x30A65ABD`.

### Cabinet sets

- **CAB-80** A folder can span several cabinets. The cabinets then form a set and share `setID`; `iCabinet` counts from 0. ([MS-CAB] 1.3, 2.1)
- **CAB-81** Neighbours are referenced by file name in the header strings, not by hash or size. ([MS-CAB] 2.1) Signing one cabinet therefore needs no change in another because of these references. (*Derived*)
- **CAB-82** Microsoft's extraction library documents that the sizes of the per-cabinet, per-folder and per-block reserve must be the same in all cabinets of a set, and has an error code for a mismatch
  (`FDIERROR_RESERVE_MISMATCH`). ([SDK] `fdi.h`)
- **CAB-83** Windows signs every cabinet of a set on its own, with the same rules as a single cabinet. Without application data, each signed cabinet has a reserve of 20 bytes, so CAB-82 holds if all cabinets of the set are signed.
  ([EXP-W]: sets of three from `makecab`)
- **CAB-84** A set with different reserve sizes (only the second cabinet signed) was still extracted correctly by `SetupIterateCabinet`, including the file that continues in the signed cabinet. ([EXP-W])
  Other extraction programs were not tested.

> **GAP G81 (filled, EXP):** CAB-83, CAB-84.

*Choice:* sign set members like single cabinets. All cabinets of a set should be signed. (CAB-82)

## Where the signature is stored

- **CAB-90** A file is a cabinet if it starts with the four bytes of CAB-10. ([MS-CAB] 2.1)
- **CAB-91** Windows returns the signature of a cabinet as one Authenticode message; for a file without a signature the documented error is `CRYPT_E_NO_MATCH`. ([SIPGET]; [SDK] `mssip.h`)
- **CAB-92** Microsoft's documents connect the signature with the reserved space of a cabinet: 6144 bytes "need to be reserved" for code signing. ([CABSDK] Cabarc `-s`, FCICreate; [BLOG]) The current tools need no prepared space, see CAB-99.
- **CAB-93** The header comment on `CRYPT_E_FILERESIZED` says that storing a signature can resize a cabinet, and that the digest must be created again after that. ([SDK] `mssip.h`)
- **CAB-94** Microsoft's patent on embedded signatures names cabinet files and describes a header reference with position and size of the signature, so that the signature can be left out of the digest. ([PATENT] abstract; column 3 lines 33 to 47)
- **CAB-95** The message is stored **behind** the cabinet data. The header reserve refers to it. Layout of `abReserve` in a signed cabinet, with `L` = length of the application data:

  | Offset | Size | Content |
  |---|---|---|
  | 0 | 2 | `L`, 0 if there is no application data |
  | 2 | 2 | 16, the length of the signature reference |
  | 4 | `L` | application data |
  | 4 + `L` | 4 | file offset of the message |
  | 8 + `L` | 4 | size of the message including padding |
  | 12 + `L` | 8 | zero |

  With `L` = 0 the reserve has 20 bytes and starts with `00 00 10 00`; offset and size are then at file offsets 44 and 48. ([ARCADE] for `L` = 0; [EXP-W] for all cases)
- **CAB-96** `cbCabinet` does not include the message and equals its file offset. The message ends at the end of the file. ([ARCADE], comment in the tests; [EXP-W])
  Windows checks this: bytes between data and message make the signature invisible, bytes behind the message give a digest error. ([EXP-W])
- **CAB-97** The message is padded with zeros to a multiple of 8 bytes, and the size field includes the padding. ([EXP-W]: 1567 → 1568, 1516 → 1520)
  Verification also accepted no padding and padding to 4 and 16, but not padding to 512 or a size field without the padding. ([EXP-W])
- **CAB-98** The 8 zero bytes and bytes behind the reference are not checked. ([EXP-W])

> **GAP G10 (filled, S2 and EXP):** CAB-95 to CAB-98.

### Existing reserve areas

- **CAB-99** What `signtool` does with the reserve of an unsigned cabinet ([EXP-W]):

  | Existing reserve | Result |
  |---|---|
  | none, or `cbCFHeader` = 0 | reserve of 20 bytes, `L` = 0 |
  | first four bytes zero, at least 4 bytes (tested 4 to 60000, for example the documented 6144) | replaced by 20 bytes. The file **shrinks** if the old reserve was larger. Everything behind the first four bytes is dropped, even if it is not zero |
  | exactly 20 bytes, first four zero, second length not 16 | fails with 0x80092025 (`CRYPT_E_FILERESIZED`) |
  | two lengths `A`, `B` with `4 + A + B` ≤ `cbCFHeader` | `L` = `A`, the application data is kept, `B` becomes 16, the rest is dropped. The new reserve is rounded up to a multiple of 4 |
  | lengths that do not fit, or fewer than 4 bytes | fails with 0x8007000B (bad format) |
  | per-folder reserve | kept |
  | per-block reserve (`cbCFData` > 0) | fails with 0x8007000B. A signature written by the own script is not found either |

> **GAP G80 (filled, EXP):** CAB-99.

*Choice* for a signer: do the same, with one difference. 20 zero bytes are a valid input; the result is identical to that of a cabinet without reserve, and Windows accepts it. ([EXP-W])
The same holds for a signed cabinet with application data that is signed again, which `signtool` can refuse with 0x8007000B.

### Reading

1. Check CAB-90 and the reserve flag. Without a reserve the cabinet is unsigned.
2. Read `L` and the second length and check that both parts fit. (CAB-99) If the second length is not 16, the cabinet is unsigned.
3. Read offset and size. Size 0: unsigned. Otherwise require offset = `cbCabinet` and offset + size = file length. (CAB-96)
4. Parse the message with [signature.md](signature.md). *Choice:* bytes behind it are ignored.
5. *Choice:* the cabinet counts as signed if the digest in the message is the digest of the cabinet.

## Digest calculation

The digest is taken from the final layout: first bring the reserve to its new size (CAB-70 to CAB-74), then calculate. (CAB-93)

1. Hash the header fields in file order, but leave out `reserved1` (4 bytes), `cbCFHeader`, `cbCFFolder` and `cbCFData` (4 bytes).
   This means: bytes 0 to 3, bytes 8 to 35. `iCabinet` **is** included, and so are `cbCabinet`, `coffFiles`, `reserved2`, `reserved3` and `setID`. (**CAB-100**)
2. Of `abReserve`, hash the first length field (2 bytes) and the `L` bytes of application data. Leave out the second length field and the 16 bytes of the reference, including anything behind it. (**CAB-101**)
3. Hash everything from the end of the reserve up to `cbCabinet` as it is: strings, all folder entries, all file entries, all data blocks. (**CAB-102**)
4. The message is not part of the digest. (**CAB-103**)

Because offset and size of the message are left out, the digest does not depend on the length of the message. (*Derived* from CAB-101)

> **GAP G11 (filled, EXP):** CAB-100 to CAB-103.
> Evidence: digests of 84 signatures made by `signtool` predicted correctly, with SHA-1, SHA-256 and SHA-384 ([EXP-W]); every byte changed one at a time in two signed files ([EXP-W]);
> ten different cabinets signed from this specification accepted by Windows, and 25 variants of the rule that differ in one field all rejected with `TRUST_E_BAD_DIGEST` ([EXP-W]).

Not every cabinet can be signed this way: with a gap between file entries and data, `signtool` fails with 0x8007000B and verification of an own signature fails. Bytes behind `cbCabinet` of an unsigned file: `signtool` fails the same way. ([EXP-W]) (**CAB-104**)

## Signed content

The outer structures (`ContentInfo`, `SignedData`, `SpcIndirectDataContent`, signer attributes) are those of [signature.md](signature.md). `messageDigest.digest` is the digest above.

- **CAB-110** `data.type` is `1.3.6.1.4.1.311.2.1.28` (`SPC_LINK_OBJID`, name from [SDK]). `data.value` is an `SpcLink` with the choice `moniker`. ([EXP-W], and one file signed before 2023)
- **CAB-111** The identifier `1.3.6.1.4.1.311.2.1.25` (`SPC_CAB_DATA_OBJID`, [SDK]) is not used by the tested version of `signtool`.
- **CAB-112** `moniker.classId` is the value of SIG-23. `moniker.serializedData` contains the DER encoding of one attribute set with the *enhanced hash*:

  ```asn1
  SET OF {
      SEQUENCE {
          OBJECT IDENTIFIER 1.3.6.1.4.1.311.2.5.1,     -- szOID_ENHANCED_HASH
          SET OF { OCTET STRING }                      -- enhanced hash
      }
  }
  ```
- **CAB-113** The enhanced hash is the digest of 4 bytes: the value of `cbCabinet` in the signed file, little-endian. The algorithm is the one of the file digest. ([EXP-W])

> **GAP G12 (filled, EXP):** CAB-110 to CAB-112. The verifier did not check the type: the types `.2.1.25`, `.2.1.15` and an unknown one were accepted with a correct digest. ([EXP-W])

> **GAP G13 (filled, EXP):** CAB-112, CAB-113. A correct enhanced hash is accepted. A wrong one and an empty moniker are rejected with `TRUST_E_BAD_DIGEST`. Without it, with an `SpcLink.file` instead of the moniker, the signature is **accepted**: the
> enhanced hash is not required on the tested build. ([EXP-W])

*Choice:* write the enhanced hash like Windows does.

Example for `cbCabinet` = 5616 (`F0 15 00 00`) and SHA-256, complete `data.value`:

```text
A1 48                                                  SpcLink.moniker
   04 10 A6 B5 86 D5 B4 A1 24 66 AE 05 A2 17 DA 8E 60 D6
   04 34                                               serializedData
      31 32 30 30
         06 0A 2B 06 01 04 01 82 37 02 05 01           1.3.6.1.4.1.311.2.5.1
         31 22 04 20 E3 50 16 3B 0A F5 A8 51 B5 C3 F1 19 3C 78 5F 90 57 73 00 D4 D3 01 5A A7 37 D5 70 89 DA 98 2C A5
```


## Writing the signature

1. Validate the file. If it is signed, treat it as unsigned: ignore the message and keep only the application data. (CAB-99) This replaces the signature, as `signtool` does. ([EXP-W], "sign again")
2. **CAB-120** Build the new reserve: `L`, 16, application data, `cbCabinet` after the change, size 0, 8 zero bytes. Its size is `20 + L`, rounded up to a multiple of 4 with zeros. Replace the old reserve with CAB-70 to CAB-74; `d` can be negative.
3. Calculate the digest and the enhanced hash. (CAB-100 to CAB-103, CAB-113)
4. Build the signed content and the message, including the timestamp. ([signature.md](signature.md), [timestamp.md](timestamp.md))
5. Pad the message to a multiple of 8, write its size into the reserve and append it at `cbCabinet`. (CAB-95 to CAB-97)

*Choice:* the digest is computed for the new header while the file still has the old one. The file is not changed before the message is complete.

### Second signature

Not implemented.

- **CAB-121** `signtool sign /as` adds a second signature to a cabinet as a nested signature (SIG-60). Both signatures cover the same file bytes with their own digest algorithm; size field and padding are updated. ([EXP-W], "append")

> **GAP G82 (filled, EXP):** cabinets: yes, CAB-121. Installer packages: no, see [installer.md](installer.md#second-signature).

## Removing the signature

- **CAB-130** `signtool remove /s` does not support cabinets ("Unsupported file type"). ([EXP-W]) There is no Windows behaviour to copy.

*Choice:* cut the file at `cbCabinet` and set offset and size in the reference to 0. The reserve stays, so nothing else in the file moves. Windows treats the result as unsigned ([EXP-W]), and it is a valid input for signing again.

## Validation and error cases

*Choice* throughout; the rules follow from the statements named. All reads need bounds checks, all sums 64-bit arithmetic.

| Check | Based on |
|---|---|
| File has at least 36 bytes and starts with "MSCF" | CAB-10 |
| Version is 1.3 | CAB-16, CAB-17 |
| `reserved1`, `reserved2`, `reserved3` are not 0: accept and keep. `signtool` signs such files; only `reserved1` is outside of the digest | CAB-11, CAB-100, [EXP-W] |
| `cbCFHeader` ≤ 60,000 | CAB-30 |
| `cbCFData` is 0, otherwise reject | CAB-99 |
| Reserve content is structured, otherwise reject | CAB-99 |
| Every string ends within 256 bytes | CAB-34 to CAB-37 |
| File entries start directly behind the folder entries, data directly behind the file entries, all blocks are contiguous and end at `cbCabinet`; otherwise reject | CAB-104, CAB-05, CAB-12 |
| Unsigned: `cbCabinet` = file length. Signed: `cbCabinet` + size = file length. Otherwise reject | CAB-96, CAB-104 |
| Result larger than `0x7FFFFFFF` bytes: reject | CAB-65 |

## How to verify the result on Windows

1. `signtool verify /pa /v file.cab` checks the embedded signature with the default Authenticode policy. ([SIGNTOOL])
2. Extract all files and compare them with the input, to show that the change of the header did not damage the container. Do this for a cabinet with two or more folders, since a forgotten `coffCabStart` breaks only the later ones.
3. Use the cabinet as an external cabinet of an installer package that lists it in `MsiDigitalSignature`, see [installer.md](installer.md#external-cabinets).
4. Negative test: change one data byte; verification must fail.

## Gaps

| Id | State |
|---|---|
| G10 | filled (S2, EXP) |
| G11 | filled (EXP) |
| G12 | filled (EXP) |
| G13 | filled (EXP), not required |
| G80 | filled (EXP) |
| G81 | filled (EXP); extraction of mixed sets tested with one Windows function only |
| G82 | filled (EXP) |

All EXP statements about acceptance hold for the tested build, Windows 11 build 26300.10253 with `wintrust.dll` 10.0.26100.10248, and `signtool` 10.0.28000.3231. Older Windows versions were not tested.
