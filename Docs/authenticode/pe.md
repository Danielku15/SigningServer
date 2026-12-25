# PE images (exe, dll, sys, ...)

**Status: complete.** An implementer can sign, replace, remove and verify PE32 and PE32+ images from this document,
[signature.md](signature.md) and [timestamp.md](timestamp.md).
Filled gaps: G01, G22, G73, G74. Open gap: G60 (page hashes, optional).

## Scope

All files in the PE format: `.exe`, `.dll`, `.sys`, `.ocx`, `.efi` and others. What matters is the content, not the file extension.
Creating PE files, strong names and page hashes are out of scope.

Conventions: numbers in the file are little-endian. `O` is the file offset of the optional header. `u16` and `u32` are unsigned values of 2 and 4 bytes.
*Derived* marks a statement that follows from the statements named with it.
*Choice* marks a decision of this project; it has no source, needs none and is not a claim about Windows.

## Sources

All opened on 2026-12-25.

| Key | Class | Source | Version, licence |
|---|---|---|---|
| [PECOFF] | S1 | [PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) | live page. Facts restated only |
| [AUTHPE] | S1 | [Windows Authenticode Portable Executable Signature Format](http://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx) | 1.0, 2008. Copyrighted, facts restated only |
| [SDK] | S1 | `WinTrust.h` in [Microsoft.Windows.SDK.CPP 10.0.28000.3231](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP/10.0.28000.3231) | proprietary, only names and numbers |
| [ADV] | S1 | [Security Advisory 2915720](https://learn.microsoft.com/en-us/security-updates/securityadvisories/2014/2915720) | 1.4, 2014-07-29 |
| [CHKSUM] | S1 | [CheckSumMappedFile](https://learn.microsoft.com/en-us/windows/win32/api/imagehlp/nf-imagehlp-checksummappedfile) | page metadata 2024-02-22 |
| [SIGNTOOL] | S1 | [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) | page metadata 2026-11-20 |
| [TRANSPLANT] | S2 | [microsoft/secureboot_objects authenticode_transplant.py](https://github.com/microsoft/secureboot_objects/blob/81b51ff1a4bcbba9f61464df6c2d9413b86f687d/scripts/authenticode_transplant.py) | commit 81b51ff1, BSD-2-Clause-Patent |
| [PEBUILDER] | S2 | [dotnet/runtime PEBuilder.cs](https://github.com/dotnet/runtime/blob/da883dadc761378a65bb3deb28ec299082d2ccb6/src/libraries/System.Reflection.Metadata/src/System/Reflection/PortableExecutable/PEBuilder.cs) | commit da883dad, MIT |
| [EXP-A] | EXP | public signed files, see [signature.md](signature.md#observations) and [Observations](#observations) | |
| [EXP-W] | EXP | Own experiments with images signed from this specification, with deliberate deviations, and by `signtool` 10.0.28000.3231; judged by `WinVerifyTrust` and `signtool verify` | Windows 11 build 26300.10253, 2026-12-26 |

## File layout

### Headers

| Field | Offset | Size | Source |
|---|---|---|---|
| offset of the PE signature, `e_lfanew` | 0x3C | u32 | [PECOFF], Signature |
| PE signature `50 45 00 00` | `e_lfanew` | 4 | [PECOFF], Signature |
| NumberOfSections | `e_lfanew` + 6 | u16 | [PECOFF], COFF File Header |
| SizeOfOptionalHeader | `e_lfanew` + 20 | u16 | [PECOFF], COFF File Header |
| optional header | `O` = `e_lfanew` + 24 | SizeOfOptionalHeader | [PECOFF], COFF File Header (fields up to offset 20); [TRANSPLANT] `apply_signature_to_pe`: 4 + 20 bytes |
| Magic: 0x10B = PE32, 0x20B = PE32+ | `O` + 0 | u16 | [PECOFF], Optional Header |
| SizeOfHeaders | `O` + 60 | u32 | [PECOFF], Windows-Specific Fields |
| CheckSum | `O` + 64 | u32 | [PECOFF], Windows-Specific Fields |
| NumberOfRvaAndSizes | `O` + 92 (PE32), `O` + 108 (PE32+) | u32 | [PECOFF], Windows-Specific Fields |
| Certificate Table entry, index 4 | `O` + 128 (PE32), `O` + 144 (PE32+) | 8 | [PECOFF], Data Directories |
| section table | `O` + SizeOfOptionalHeader | 40 per section | [PECOFF], Section Table |

- **PE-01** The offsets are the ones of the table. The 8 bytes of the Certificate Table entry are u32 file offset and u32 size.
  This is the only directory entry that holds a file offset and not an address in memory. ([PECOFF], Data Directories, Attribute Certificate Table)
- **PE-02** In a section header, SizeOfRawData is at offset 16 and PointerToRawData at offset 20, both u32. ([PECOFF], Section Table)
- **PE-03** The Certificate Table entry exists only if NumberOfRvaAndSizes is at least 5 and the entry lies inside SizeOfOptionalHeader. ([PECOFF], Optional Header, demands both checks)
  Without it the file cannot be signed: report an error. (*Derived*)

Examples ([EXP-A]):

| File | Magic | e_lfanew | CheckSum at | Certificate Table entry at | Entry (offset, size) |
|---|---|---|---|---|---|
| 1 `System.Text.Json.dll` | 0x10B | 0x80 | 0xD8 | 0x118 | 0x94400, 0x2938 |
| 2 `node.exe` | 0x20B | 0x138 | 0x190 | 0x1E0 | 0x4EF8E00, 0x2890 |

### Certificate table

- **PE-10** The table is a sequence of entries. Each entry starts at a multiple of 8. ([PECOFF], Attribute Certificate Table)
- **PE-11** The entry is a `WIN_CERTIFICATE`:

  | Offset | Size | Field | Value for Authenticode |
  |---|---|---|---|
  | 0 | u32 | dwLength | see PE-12 |
  | 4 | u16 | wRevision | 0x0200 |
  | 6 | u16 | wCertificateType | 0x0002 |
  | 8 | | bCertificate | PKCS#7 `ContentInfo`, then zero bytes |

  ([PECOFF], Attribute Certificate Table; [SDK] `WIN_CERTIFICATE`)
- **PE-12** `dwLength` = 8 + length of the PKCS#7 data + padding, where the padding of 0 to 7 zero bytes makes the sum a multiple of 8.
  ([PECOFF]; [TRANSPLANT] `create_win_certificate`; [EXP-A] 1: 8 + 10539 + 5 = 10552)
- **PE-13** The size in the Certificate Table entry is the sum of all entries including padding. ([PECOFF])
- **PE-14** The next entry is at the offset of the current one plus `dwLength`, rounded up to a multiple of 8. The walk ends exactly at the end of the table; otherwise the table is damaged. ([PECOFF])
- **PE-15** After the PKCS#7 data there is nothing but the zero padding. With the stricter check that administrators can turn on, Windows treats a file with other data in the structure as unsigned. ([ADV])

## Reading a signature

- **PE-20** An entry with offset 0 or size 0 means that there is no table. ([TRANSPLANT] treats offset 0 as unsigned)
- **PE-21** The length of the PKCS#7 data is given by the DER length of its outer SEQUENCE. The rest of `bCertificate` is padding. (*Derived from PE-12*)
- **PE-22** Revision 0x0100 is only for old signatures. ([PECOFF]) Windows accepts Authenticode entries with both revisions. ([EXP-W])
  Entries that are not of type 0x0002 are not Authenticode. ([EXP-W])
- **PE-23** *Choice:* reject the file if the table is outside of the file or overlaps the section table or section data.
- **PE-24** Windows evaluates the first entry only. If it is not Authenticode or its digest is wrong, a valid second entry does not help. ([EXP-W])
- **PE-25** *Choice:* a file counts as signed if the digest in its first entry is the digest of the file. A file that was changed after signing is not signed. Certificates and their trust are not checked.

## Digest calculation

- **PE-30** The digest covers the file except: the CheckSum field (4 bytes), the Certificate Table entry (8 bytes) and the certificate table. ([PECOFF], appendix A; [AUTHPE], Calculating the PE Image Hash)

Let `len` be the file length, `c` the offset of CheckSum, `d` the offset of the Certificate Table entry, `va` and `size` the values of that entry.
For an unsigned file `va = len` and `size = 0` after the padding of step 1.

1. **PE-31** Only for a file without certificate table: append zero bytes until the length is a multiple of 8. They belong to the file from now on and are digested.
   (zero padding before the table: [PECOFF]; that it is digested: step 14 of [AUTHPE] includes everything between the last section and the table. See the example below.)
   If the file already has a table, no padding is needed, because the table starts at a multiple of 8.
2. **PE-32** Digest the bytes `0` to `c`. ([AUTHPE] step 3)
3. **PE-33** Digest `c + 4` to `d`. ([AUTHPE] steps 4, 5)
4. **PE-38** Digest `d + 8` to `va` in one go. This includes gaps between the sections, data after the last section, for example the payload of an installer or debug data, and the padding of step 1.
   ([TRANSPLANT] `compute_authenticode_hash`; [EXP-W]; the digests of [EXP-A] 1 to 4 were reproduced this way)
   [AUTHPE] steps 7 to 14 digest the headers, each section in the order of its position, and the rest. This gives the same result if the sections follow each other without gaps, starting at SizeOfHeaders, and Windows rejects it for the others.
5. **PE-37** Finish the digest. ([AUTHPE] step 15)

- **PE-39** A file cannot be signed if section data (SizeOfRawData not 0) ends outside of the file, or if anything follows the certificate table. SignTool refuses such files, and Windows does not accept signatures in them. ([EXP-W])

> **GAP G73 (filled, EXP):** What does Windows digest if there are gaps between sections, sections that overlap, or a first section that does not start at SizeOfHeaders?
> Everything up to the certificate table (PE-38). SignTool signed ten unusual layouts this way. Signatures with the digest of [AUTHPE] steps 7 to 14 were rejected where the two differ, and a changed byte in a gap makes the signature invalid. ([EXP-W])

> **GAP G74 (filled, EXP):** What does Windows do with data after the certificate table, and with several Authenticode entries in one table?
> It treats files with data after the table as unsigned, whether the data was digested or not (PE-39), and evaluates only the first entry (PE-24).

### Example with data after the sections and padding

[EXP-A] 4, an installer: the last section ends at 190464, the table starts at 6448608. In between are 6258144 bytes that belong to no section; the last two are `00 00`.

- SHA-256 as described above: `16a7f809138f58fe9aedc6dda2928cefdfb16fc22b623e197f9d776f7820d9d0`. This is the value in the signature.
- The same without the last two zero bytes: `c3b4b053548b850885100bd73fb752d9a497294e51e226152dba1fac2c23ff9d`.

So the data after the sections counts, including the zero bytes directly before the table.

## Signed content

The structures are specified in [signature.md](signature.md). For PE:

- **PE-40** `SpcIndirectDataContent.data.type` is SPC_PE_IMAGE_DATA_OBJID, 1.3.6.1.4.1.311.2.1.15. ([AUTHPE]; [SDK])
- **PE-41** `data.value` is:

  ```asn1
  SpcPeImageData ::= SEQUENCE {
      flags  BIT STRING { includeResources(0), includeDebugInfo(1), includeImportAddressTable(2) },
      file   [0] EXPLICIT SpcLink }
  ```

  ([AUTHPE]; tag of `file`: **GAP G01 (filled, EXP)**, [EXP-A] 1 to 4)
- **PE-42** The value is always these 11 bytes: `30 09 03 01 00 A0 04 A2 02 80 00`. That is an empty bit string and an empty file name. ([EXP-A] 1 to 4)
- **PE-43** `flags` does not influence the digest, neither for signing nor for verifying. ([AUTHPE])
  **GAP G22 (filled, S1 and EXP):** the bits are named in PE-41. Embedded signatures have no bit set. PE members of catalogs have bits 0 and 2 (`03 02 05 A0`), see [catalog.md](catalog.md).
- **PE-44** [AUTHPE] says that the file name is the text `<<<Obsolete>>>`. The examined files have an empty text. Write the empty one.
- **PE-45** `messageDigest.digest` is the digest from PE-30 to PE-37.

The complete `SpcIndirectDataContent` for SHA-256 is `30 4C 30 17 06 0A 2B 06 01 04 01 82 37 02 01 0F 30 09 03 01 00 A0 04 A2 02 80 00 30 31 30 0D 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20` followed by the digest.
A full example is in [signature.md](signature.md#worked-example).

## Writing the signature

1. **PE-50** If the file has a certificate table, remove it: cut the file at `va`. ([TRANSPLANT] `apply_signature_to_pe`) See also PE-39 and PE-61.
2. **PE-51** Append zero bytes until the length is a multiple of 8. ([PECOFF])
3. **PE-52** Compute the digest, build the PKCS#7 data, add a timestamp if wanted. The length of the signature has no influence on the digest. (*Derived from PE-30*)
4. **PE-53** Append the `WIN_CERTIFICATE` entry of PE-11 with its padding. ([PECOFF])
5. **PE-54** Write the start of the table and its size into the Certificate Table entry. ([PECOFF]; [TRANSPLANT])
6. **PE-55** The table has one entry. More signatures are nested inside of the PKCS#7 data. ([SIGNTOOL] `/as`; [signature.md](signature.md#nested-signatures-optional))
7. **PE-56** Compute the checksum of the complete new file and write it to CheckSum. (PE-70)

- **PE-57** The table is at the end of the file. ([EXP-A] 1 to 4: offset plus size is the file length)
- **PE-58** Offset and size are u32, so the table must start below 4 GiB. (*Derived from PE-01*)
- **PE-59** *Choice:* the file is not changed before the signature including its timestamp is complete. If one of these steps fails, the file stays as it was.

Replacing the timestamp of a signed file, or adding a nested signature: take the PKCS#7 data from the table, change it, then do steps 1, 4, 5 and 7. The digest stays the same. (*Derived from PE-30*)

## Removing the signature

- **PE-60** Cut the file at `va`, set the 8 bytes of the Certificate Table entry to zero and compute the checksum again. (*Derived from PE-20, PE-30, PE-70*) SignTool has the same function as `remove /s`. ([SIGNTOOL])
- **PE-61** The table can hold entries that are not Authenticode. ([PECOFF]) *Choice:* signing and removing always drop the complete table.
  SignTool replaces a single entry of another type in the same way. From a table with more entries it removes only one, and the result can be a file that Windows rejects. ([EXP-W])
- **PE-62** The padding of PE-51 cannot be recognised later and stays in the file, up to 7 zero bytes. The digest of the file is not changed by removing the signature. (*Derived from PE-31, PE-38*)

## Checksum

- **PE-70** Algorithm ([PEBUILDER] `CalculateChecksum`; verified in [EXP-A] 1 to 4):
  1. Treat the CheckSum field as zero.
  2. `sum = 0`. For every u16 of the file: `sum = sum + value`, then `sum = (sum & 0xFFFF) + (sum >> 16)`.
  3. If the length is odd, the last byte is the low byte of a u16 whose high byte is 0.
  4. The result is `sum` plus the file length, as u32.
- **PE-71** The certificate table is included. ([PECOFF], appendix A: the checksum covers the whole file with its certificates)
- **PE-72** Windows checks the value for drivers, for DLLs that are loaded at boot time and for DLLs of critical processes. ([PECOFF], CheckSum) It is recommended for all images. ([CHKSUM])
  *Choice:* always write the right value, also if it was 0 or wrong before.
  Windows accepts signatures in files with a wrong checksum. ([EXP-W]) SignTool keeps the error of some wrong values. ([EXP-W])

Example: the 5 bytes `FF FF 02 00 FF` (without a CheckSum field) give 0xFFFF, then 0x0002, then 0x0101, plus the length 5 = 0x0106. (computed)

| File of [EXP-A] | Stored and computed checksum |
|---|---|
| 1 `System.Text.Json.dll` | 0x0009BFAC |
| 2 `node.exe` | 0x04F0AFDF |
| 3 `nuget.exe` | 0x0041A4D2 |
| 4 `npp.8.7.1.Installer.exe` | 0x00629134 |

## Page hashes (optional)

> **GAP G60 (open, optional):** What is the format of the page hash attribute?
> Known: it is stored in `SpcPeImageData.file` as a `moniker` with the class id of SIG-23 in [signature.md](signature.md), and [AUTHPE] says that the content is out of its scope.
> The OIDs are 1.3.6.1.4.1.311.2.3.1 and 1.3.6.1.4.1.311.2.3.2 ([SDK] `SPC_PE_IMAGE_PAGE_HASHES_V1_OBJID`, `_V2_OBJID`).
> Effect: page hashes are not written. SignTool can also sign without them (`/nph`, [SIGNTOOL]).
> A signature is not usable where Windows demands page hashes. App Control lists this as [verification error 10](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-tag-explanations).

## Validation and error cases

| Case | Behaviour | Based on |
|---|---|---|
| No `PE\0\0` signature or unknown Magic | not a PE file | [PECOFF] |
| Fewer than 5 data directories | error, cannot be signed | PE-03 |
| Section data outside of the file | error, damaged file | PE-39 |
| Data after the certificate table | error | PE-39 |
| Further entries or entries of another type in the table | replaced or removed with the table | PE-61 |
| File is 4 GiB or larger | error | PE-58 |

The tests read every written file again, compare its digest with the signed content, and check the position of the table and the checksum.

## Verifying on Windows

`signtool verify /pa /v <file>`; for drivers `signtool verify /kp /v <file>`. ([SIGNTOOL])
Test the stricter check of [ADV] as well: registry value `EnableCertPaddingCheck` = `1` under `HKLM\Software\Microsoft\Cryptography\Wintrust\Config`, on 64-bit Windows also under `Wow6432Node`.

## Contradictions between sources

| Topic | Sources | Used here |
|---|---|---|
| `dwLength` | [AUTHPE]: length of `bCertificate`. [PECOFF], [TRANSPLANT], [EXP-A]: header and padding included | PE-12 |
| Data between sections | [AUTHPE]: section by section. [TRANSPLANT]: everything. [EXP-W]: everything | PE-38 |
| Data after the table | [AUTHPE] step 14: one block that begins after the sections. [TRANSPLANT]: also digests data after the table. [EXP-W]: such files are never valid | rejected (PE-39) |
| Text in `SpcPeImageData.file` | [AUTHPE]: `<<<Obsolete>>>`. [EXP-A]: empty | empty (PE-44) |

## Observations

The files, hashes and commands are in [signature.md](signature.md#observations). For each file the PE digest was computed as in PE-38 and compared with the signed content, the checksum was computed as in PE-70,
and the table was walked as in PE-14. All values matched. Table sizes: 1: 10552 bytes with 5 bytes padding, 2: 10384 with 0, 3: 16088 with 5, 4: 10576 with 5.

## Gaps

| Id | State | Effect |
|---|---|---|
| G01 | filled (EXP) | none |
| G22 | filled (S1, EXP) | none |
| G60 | open, optional | no page hashes |
| G73 | filled (EXP) | none |
| G74 | filled (EXP) | data after the table is rejected, one table entry is written |
