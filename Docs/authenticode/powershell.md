# PowerShell files (ps1, psm1)

**Status: complete** for scripts in UTF-8, UTF-16LE with byte order mark (BOM) and the system code page.
SigningServer signs `.ps1` and `.psm1`. The other file types are described, but not implemented.
Filled gaps: G40 to G43. Open gap: G90 (UTF-16 without BOM, such scripts are rejected).

The digest rule and the block format rest on class EXP: a recomputation over 293 published files that others signed on Windows, and own experiments. No Microsoft document describes them.

## Scope

Signing, reading and removing the embedded signature of PowerShell text files. Catalog signatures for scripts are in [catalog.md](catalog.md),
the PKCS#7 `SignedData`, certificates and algorithms in [signature.md](signature.md), timestamps in [timestamp.md](timestamp.md).
Windows Script Host files (`.vbs`, `.js`, `.wsf`) are out of scope.

*Derived* marks a statement that follows by logic from the statements named with it. *Choice* marks a decision of this project; it is not a
claim about Windows.

## Sources

All opened on 2026-12-25.

| Key | Class | Source | Version, licence |
|---|---|---|---|
| [ENC-GUIDE] | S1 | [Encoding Guidance for Signed PowerShell Scripts](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/11/powershell-sip-canonical-repair), KB 5135999 | 2026-11-10 |
| [ENC-TOOL] | S1 | [Repair-SignedPowerShellUtf8.ps1](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/11/powershell-sip-repair-script), KB 5136213, script published by Microsoft | 2026-11-10, no licence stated. Facts only, no code taken |
| [ABOUT] | S1 | [about_Signing](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_signing?view=powershell-7.6), also in the 5.1 view | 2025-09-29 (7.6), 2025-01-30 (5.1) |
| [SETSIG] | S1 | [Set-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature?view=powershell-7.5), also in the 5.1 view | opened version |
| [GETSIG] | S1 | [Get-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature?view=powershell-7.5) | opened version |
| [CHARENC] | S1 | [about_Character_Encoding](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-7.5) | opened version |
| [ITU] | S1 | [IsTextUnicode](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-istextunicode) | opened version |
| [WINRS] | S2 | [microsoft/windows-rs](https://github.com/microsoft/windows-rs/blob/a1298c8ccc4da062ba1b8c248fff894682fb6821/crates/libs/windows/src/Windows/Win32/Globalization/mod.rs#L9880), constants `IS_TEXT_UNICODE_*` | commit a1298c8c, MIT or Apache-2.0 |
| [PSREPO] | S2 | [PowerShell/PowerShell](https://github.com/PowerShell/PowerShell/tree/6460b241f9291c850a0df92000b3544191739748) | commit 6460b241, MIT. It calls Windows for signing and contains no signing code of its own |
| [EXP] | EXP | Signed files in public packages, see below | 23 packages, 293 files |
| [EXP-W] | EXP | Own experiments with files signed from this specification, with deliberate deviations, and by `Set-AuthenticodeSignature` and `signtool`; judged by `WinVerifyTrust` and `signtool verify` | Windows 11 build 26300.10253, 2026-12-26 |

Supporting only, never the basis of a statement: jsign and relic. Both describe the same digest and the same
block. They differ for files without BOM, see "Contradictions".

### Class EXP: recomputation from published files

[EXP] checks the rules PS-11 to PS-53 against files that other people signed on Windows and published. The Windows version that signed the files is unknown.

- **Input:** all files with a signature block in the packages below, from `https://www.powershellgallery.com/api/v2/package/<name>/<version>`.
- **Method:** read the block, decode the PKCS#7 message, take the digest from the signed content, recompute it with PS-40 to PS-44, compare.
- **Result:** 293 of 293 digests are equal, all SHA-256.

| Kind of file | Files | Equal |
|---|---|---|
| No BOM, ASCII only | 233 | 233 |
| No BOM, other characters present, decoded as Windows-1252 | 5 | 5 |
| UTF-8 BOM (2 of them with non-ASCII characters) | 45 | 45 |
| UTF-16LE BOM (1 of them with non-ASCII characters) | 10 | 10 |

Packages that cover all cases, with the SHA-256 of the downloaded file:

| Package | SHA-256 | Covers |
|---|---|---|
| PSReadLine 2.3.6 | `b05dcd2e85569f0f941be028e5acaf715824b8ce0ced2a25aa8b2bd775247683` | ps1, psm1, psd1, ps1xml |
| PackageManagement 1.4.8.1 | `7e1f8a75b6bc8a83d8abff79f6690fc1dfbd534fd3e5733d97e19bcb5954c13e` | UTF-16LE, UTF-8 BOM, mof |
| PSScriptAnalyzer 1.23.0 | `b9969345f78251112fb75bdddc789be8689a343472a2e09762303aa03287afab` | LF files, files without final line break |
| PowerShellGet 2.2.5 | `6b8cebf2a464eaeb31b0a6d627355c30d9d1899dba0ce3bdd0d4e7afca148673` | mixed line breaks |
| ThreadJob 2.0.3 | `0bf995c82a62ac4bd95d525ad90c9bb5556628505088a1f5793c8b9cfc537580` | UTF-8 BOM |
| Pester 6.3.0 | `cb60972ace947c6f4ca37b4d32fef91b49bfc317bc3a66fddf74d4193fc2a3a2` | no BOM, U+2014 |
| Microsoft.PowerShell.Archive 1.2.7 | `ff3ad10bcdad600e53329d6c81468e9d86b04fc3316a6597e448f78a64d90583` | no BOM, U+00B2 and others |
| GuestConfiguration 4.12.0 | `f54425787cb26bd50f42b1b339243ec31a50267f4799800cbf82a73ee8c48d36` | no BOM, bytes undefined in Windows-1252 |
| MicrosoftTeams 8.1.0 | `78c5f73347a97b2e4810222e702f79b0fe6d5c8ec4f3b52b4b2891c70b445ab7` | same |

None of the files is part of this project; the packages have their own licences.

## File types

- **PS-01** PowerShell checks signatures of `.ps1`, `.psm1`, `.psd1`, `.ps1xml`, `.cdxml` and `.xaml` files. [ABOUT], same list for 5.1 and 7.6
- **PS-02** The Microsoft repair tool treats `.ps1`, `.psm1`, `.psd1`, `.ps1xml`, `.psc1` and `.cdxml` as signed script types. [ENC-TOOL]
- **PS-03** `.mof` files that were signed with the same kind of block exist (4 files). [EXP]
- **PS-04** *Choice:* support `.ps1` and `.psm1`.
- **PS-05** `Set-AuthenticodeSignature` rejects files smaller than 4 bytes. Reject them as well. The signing functions of Windows also refuse them. ([EXP-W])
  [PSREPO] [SignatureCommands.cs L539](https://github.com/PowerShell/PowerShell/blob/6460b241f9291c850a0df92000b3544191739748/src/Microsoft.PowerShell.Security/security/SignatureCommands.cs#L539)

What differs between versions:

| Topic | Behaviour | Source |
|---|---|---|
| Encodings | Before PowerShell 7.2 scripts must be ASCII or UTF-8 without BOM; from 7.2 on any encoding works | [ABOUT] |
| Verification of a script before it runs | PowerShell first lets Windows verify the file. If this fails, it tries again with the text in the encoding it detected itself, then with the text as UTF-16LE with BOM | [PSREPO] [SecurityManager.cs L534](https://github.com/PowerShell/PowerShell/blob/6460b241f9291c850a0df92000b3544191739748/src/System.Management.Automation/security/SecurityManager.cs#L534) |
| Default digest | SHA-1 up to 7.2 and in 5.1, SHA-256 from 7.3 | [SETSIG] |
| Certificates | Default is the chain without the root | [SETSIG] |
| Malformed text | Rejected since the security update of November 2026 | [ENC-GUIDE] |

- **PS-06** *Choice:* hash algorithm and certificates as for all formats (SIG-03, SIG-16 in [signature.md](signature.md)).

## File layout

```
text of the script                    in the encoding of the file
CR LF                                 separator, not digested
# SIG # Begin signature block CR LF
# <base64, 64 characters> CR LF       repeated
# <base64, rest> CR LF
# SIG # End signature block CR LF     end of file
```

- **PS-10** The signature is a comment block at the end of the file. [ABOUT]
- **PS-11** The marker texts are `SIG # Begin signature block` and `SIG # End signature block`, in this case and spacing.
  [ENC-TOOL]; [PSREPO] [ExecutionPolicy.Tests.ps1 L370](https://github.com/PowerShell/PowerShell/blob/6460b241f9291c850a0df92000b3544191739748/test/powershell/Modules/Microsoft.PowerShell.Security/ExecutionPolicy.Tests.ps1#L370); [EXP]
- **PS-12** Every line of the block is a comment in the language of the file: [EXP]; the first row also [ENC-TOOL] and [PSREPO]

| File type | Before | After | Example |
|---|---|---|---|
| `.ps1`, `.psm1`, `.psd1` | `# ` | nothing | `# SIG # Begin signature block` |
| `.ps1xml`, `.psc1`, `.cdxml` | `<!-- ` | ` -->` | `<!-- SIG # Begin signature block -->` |
| `.mof` | `/* ` | ` */` | `/* SIG # Begin signature block */` |

- **PS-13** The content between the markers is the base64 text of the DER encoded PKCS#7 `ContentInfo`, standard alphabet with `=` padding, 64 characters per line;
  the last line has the rest. No other header or footer. [EXP]
- **PS-14** All lines of the block end with CR LF, also in files that use LF, and also the end marker line. [EXP]
- **PS-15** The block is encoded in the same encoding as the rest of the file. In a UTF-16LE file it is UTF-16LE. [EXP]
- **PS-16** A CR LF is written between the text and the block, whether or not the text already ends with a line break. [EXP]

> **GAP G41 (filled, EXP):** PS-11 to PS-16. Windows signs `.psc1` and `.cdxml` with XML comments, and refuses `.xaml`, `.pssc` and `.psrc`. A block in the style of another file type is not recognized. ([EXP-W])

## Detecting the encoding

> **GAP G42 (filled, S1):** see PS-20 to PS-27. The remaining part is G90.

- **PS-20** Windows first selects one encoding, then decodes the whole file with it. [ENC-GUIDE]
- **PS-21** A BOM selects UTF-8 (`EF BB BF`) or UTF-16 (`FF FE`, `FE FF`). [ENC-GUIDE], [ENC-TOOL]
- **PS-22** Without a BOM only the first 32 bytes (or the whole file, if shorter) decide, in this order: UTF-16 pattern, UTF-8 pattern, otherwise the system code page
  of the machine. [ENC-GUIDE]; order from [ENC-TOOL]
- **PS-23** A file of 0 or 1 bytes counts as code page text. [ENC-TOOL]
- **PS-24** The UTF-16 pattern is the Windows function `IsTextUnicode` with the tests ASCII16, REVERSE_ASCII16, CONTROLS, REVERSE_CONTROLS, SIGNATURE, REVERSE_SIGNATURE,
  ILLEGAL_CHARS, ODD_LENGTH, DBCS_LEADBYTE and NULL_BYTES (mask `0x17DD`). The two statistical tests are not in the mask. [ENC-TOOL] for the mask, [WINRS] for the names of the bits
- **PS-25** The UTF-8 pattern matches if the first 32 bytes contain at least one byte from `0x80` up, and every such sequence is a lead byte with *n* leading one bits (*n* at least 2)
  followed by *n* - 1 bytes of the form `10xxxxxx`. A sequence that is cut off by the 32 byte limit does not match. Overlong forms are not checked. [ENC-TOOL]
- **PS-26** Consequence: a UTF-8 file without BOM whose first 32 bytes are ASCII is read in the system code page, for example 1252 or 932. [ENC-GUIDE]
- **PS-27** Bytes that are invalid in the selected encoding make signing fail, and existing signatures are reported as `NotSigned`, since the November 2026 update. [ENC-GUIDE]
- **PS-28** Windows PowerShell reads source files without BOM in the ANSI code page too. [CHARENC]
- **PS-29** In Windows-1252 the bytes `81`, `8D`, `8F`, `90` and `9D` decode to the characters with the same number (U+0081 and so on). [EXP], 2 files

Rules for this project:

- **PS-30** *Choice:* decode strictly. Fail with a clear error if a byte sequence is not valid in the selected encoding (PS-27). UTF-16 text does not have to be valid, it only needs an even length. ([EXP-W]: `Set-AuthenticodeSignature` signs a lone surrogate)
- **PS-31** *Choice:* sign files without BOM in the encoding that Windows selects (PS-22): UTF-8 or the system code page. On other systems than Windows the code page is 1252. *Derived* (PS-20, PS-22): with characters outside of ASCII, such a signature is valid only on machines where Windows selects the same encoding. [ENC-GUIDE] recommends UTF-8 with BOM.
- **PS-32** *Choice:* do not change the encoding or add a BOM without being asked. This changes the script.
- **PS-33** *Choice:* refuse a file without BOM that contains a zero byte in its first 32 bytes, because it could be UTF-16. Without a zero byte, the UTF-16 pattern never matches. ([EXP-W]: `IsTextUnicode` with the mask of PS-24 for 6334 generated headers)

> **GAP G90 (open):** Which 32 byte headers with zero bytes make `IsTextUnicode` report UTF-16 with this mask? [ITU] describes the tests, but not how they are combined into the return value.
> Effect: Windows signs UTF-16LE scripts without BOM. SigningServer rejects them and asks for a BOM.

## Detecting and reading a signature

1. **PS-34** Decode the file (PS-20 to PS-25). Search the last occurrence of the begin marker that starts at the beginning of a line. [ENC-TOOL]
2. **PS-35** The rest of the file must consist of the begin line, any number of comment lines, and the end line. The line break after the end line is optional; LF and CR LF are accepted.
   Otherwise the file has no signature. [ENC-TOOL], which defines this for the `#` style
3. **PS-36** Remove the comment prefix and suffix of PS-12 from the lines between the markers, join them and decode base64. *Derived* (PS-12, PS-13)
4. **PS-37** *Choice:* report an error when signing if there is a begin marker at the start of a line but PS-35 fails. Windows refuses such scripts too, or writes a second block that makes the signature invalid. ([EXP-W])
5. **PS-39** Windows recognizes a block only if its first marker follows a CR LF, all its lines end with CR LF, and the file ends exactly after the end line. ([EXP-W]: LF in front of or in the block, a missing or an additional line break at the end give "no signature")
   *Choice:* such a script does not count as signed, but signing replaces the block. This happens to signed scripts in version control systems and editors.

The PowerShell parser has a related rule that affects what can be signed:

- **PS-38** In a script, code after a comment that is equal or *similar* to the begin marker is a parse error. The comparison ignores case and spaces and allows fewer than 10 edits.
  [PSREPO] [tokenizer.cs L1604](https://github.com/PowerShell/PowerShell/blob/6460b241f9291c850a0df92000b3544191739748/src/System.Management.Automation/engine/parser/tokenizer.cs#L1604),
  [L1133](https://github.com/PowerShell/PowerShell/blob/6460b241f9291c850a0df92000b3544191739748/src/System.Management.Automation/engine/parser/tokenizer.cs#L1133)

## Digest calculation

Input: the bytes `B` of the file. Output: the digest for the signed content. Rules PS-40 to PS-44: [EXP], supported by the details named below.

1. **PS-40** Select the encoding (PS-20 to PS-33). Decode all of `B` including the BOM. A BOM becomes the character U+FEFF and stays part of the text.
2. **PS-41** If the file has a signature block, cut the text before the begin marker line, then remove one CR LF from the end. If the file has no block, keep the text as it is.
3. **PS-42** Encode the text as UTF-16LE. Do not add a BOM: the result starts with `FF FE` exactly if the file has a BOM.
4. **PS-43** Do not normalize line breaks, white space or Unicode forms.
5. **PS-44** Hash the bytes of step 3 with the digest algorithm of the signature.

Supporting details: [ENC-GUIDE] states that the entire file is decoded with the selected encoding. [GETSIG] states that before PowerShell 7.4 content given as bytes had to be UTF-16LE.
[ENC-TOOL] keeps a signature valid as long as the decoded text stays the same, so the digest covers text and not file bytes.

> **GAP G40 (filled, EXP):** PS-40 to PS-44, confirmed for all encodings and line breaks. Digests of the file bytes, without the BOM, with an added BOM, with normalized line breaks or without the last line break are rejected. UTF-16BE cannot be signed. ([EXP-W])

### Test vectors

1. Text `"Hello"` followed by two CR LF, ASCII file without BOM. Digest input: `22 00 48 00 65 00 6C 00 6C 00 6F 00 22 00 0D 00 0A 00 0D 00 0A 00`.
   SHA-1: `62477050f5554787eb3db75b4c4f193f07c3f977`. This value is the digest inside the block at [ExecutionPolicy.Tests.ps1 L370](https://github.com/PowerShell/PowerShell/blob/6460b241f9291c850a0df92000b3544191739748/test/powershell/Modules/Microsoft.PowerShell.Security/ExecutionPolicy.Tests.ps1#L370) (MIT). The text that was signed is
   not stated there; it was found by matching the digest. SHA-256: `2b0efe0b670cb54e5d30969a77baffdf32e96a16753116c32db35058eaf496fd` (computed).
2. The files of the [EXP] packages.

## Signed content

> **GAP G43 (filled, S2):** see PS-50 to PS-52.

- **PS-50** The content is `SpcIndirectDataContent` (OID 1.3.6.1.4.1.311.2.1.4), see [signature.md](signature.md). Its data type is OID 1.3.6.1.4.1.311.2.1.30. [PSREPO] signature block of the test file; [EXP]
- **PS-51** The value identifies a PowerShell file: version `0x00010000`, GUID `603BCC1F-4B59-4E08-B724-D2C6297EF351`, five integers 0.
  GUID: [PSREPO] [Authenticode.cs L480](https://github.com/PowerShell/PowerShell/blob/6460b241f9291c850a0df92000b3544191739748/src/System.Management.Automation/security/Authenticode.cs#L480) (named as the PowerShell provider).
  All values: decoded from the block at [ExecutionPolicy.Tests.ps1 L370](https://github.com/PowerShell/PowerShell/blob/6460b241f9291c850a0df92000b3544191739748/test/powershell/Modules/Microsoft.PowerShell.Security/ExecutionPolicy.Tests.ps1#L370); same bytes in all 293 files of [EXP]
- **PS-52** The complete DER encoding of the data type and value is the same for all file types and encodings: PS-51

```
30 34                                          SEQUENCE
   06 0A 2B 06 01 04 01 82 37 02 01 1E         OID 1.3.6.1.4.1.311.2.1.30
   30 26                                       SEQUENCE
      02 03 01 00 00                           INTEGER 0x00010000
      04 10 1F CC 3B 60 59 4B 08 4E B7 24 D2 C6 29 7E F3 51     GUID, first three fields little-endian
      02 01 00  02 01 00  02 01 00  02 01 00  02 01 00
```

- **PS-53** The digest info that follows holds the algorithm identifier with NULL parameters (`30 0D 06 09 60 86 48 01 65 03 04 02 01 05 00` for SHA-256) and the digest of PS-44. [EXP]

## Writing the signature

1. Read the file. Apply PS-05 and PS-30 to PS-33.
2. If there is a signature block, remove it (next section). Go on with the remaining text.
3. Compute the digest (PS-40 to PS-44).
4. Build and sign the PKCS#7 message with PS-50 to PS-53, add the timestamp.
5. Write the original bytes of the text unchanged, then CR LF, then the block (PS-12 to PS-16), both in the encoding of the file.
6. *Choice:* only the end of the file is written, after the signature is complete.

- **PS-54** *Choice:* copy the bytes of the text, do not decode and encode them again. This keeps the script identical even where an encoding is not reversible.
- **PS-55** *Derived* (PS-16, PS-41): the CR LF in front of the block is always added, also after a final line break. The digest computed in step 3 equals the digest that a verifier computes after cutting the block.

## Removing the signature

- **PS-60** Remove everything from the begin marker line to the end of the file. [ENC-TOOL]
- **PS-61** *Choice:* also remove the one CR LF in front of the block, because the signer added it (PS-16). This restores the file as it was before signing. The Microsoft tool keeps it.
- **PS-62** *Choice:* if there is LF instead of CR LF in front of the block, remove the LF.

## Validation and error cases

| Case | Handling | Source |
|---|---|---|
| File smaller than 4 bytes | reject | PS-05 |
| Bytes invalid in the selected encoding | reject | PS-27 |
| No BOM and non-ASCII bytes | sign in the encoding that Windows selects | PS-31 |
| No BOM and zero bytes in the first 32 bytes, or BOM `FE FF` | reject | PS-33, G40, G90 |
| Begin marker without a complete block at the end | reject | PS-37 |
| Text after the end marker | reject: Windows PowerShell would not run it | PS-35, PS-38 |
| `--` in the base64 text of an XML comment | cannot occur: `-` is not in the base64 alphabet | *Derived* (PS-13) |

## How to verify the result on Windows

```powershell
Get-AuthenticodeSignature .\file.ps1 | Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
signtool verify /pa /v file.ps1
```

Run it in PowerShell 5.1 and 7, and once more on a machine with another system code page if the file has no BOM. Then start the script with the execution policy `AllSigned`: this path decodes the text separately (see "File types").
`NotSigned` means that Windows does not find a readable block, `HashMismatch` that the digest differs. The PowerShell tests use ASCII, UTF-16LE, UTF-8 with BOM and UTF-8 without BOM, each with an even and an odd number of characters
([FileSignature.Tests.ps1 L113](https://github.com/PowerShell/PowerShell/blob/6460b241f9291c850a0df92000b3544191739748/test/powershell/engine/Security/FileSignature.Tests.ps1#L113)); use the same matrix.

## Contradictions in the sources

- [ABOUT] says that before PowerShell 7.2 only ASCII and UTF-8 without BOM work. [EXP] contains UTF-16LE and UTF-8 BOM files in modules that also support Windows PowerShell 5.1, so signing works for them. The sentence can only be about running
  or verifying a script in these versions.
- [ABOUT] says that 7.2 and later support every encoding. [ENC-GUIDE] is newer and shows that files without BOM still depend on the system code page. This document follows [ENC-GUIDE].
- jsign is quoted with "UTF-8 is assumed without BOM". [EXP] contradicts this: the 5 files without BOM and with other characters match with Windows-1252 and not with UTF-8, although they are valid UTF-8.

## Gaps

| Id | State | Effect on an implementer |
|---|---|---|
| G40 | filled (EXP) | UTF-16BE is rejected |
| G41 | filled (EXP) | none |
| G42 | filled (S1) | none |
| G43 | filled (S2) | none |
| G90 | open | files without BOM and with zero bytes in the first 32 bytes are rejected |
