# The PKCS#7 signature (Authenticode profile)

**Status: complete** for RSA and ECDSA with SHA-256, SHA-384 and SHA-512, and for old systems with SHA-1 and MD5.
Filled gaps: G01, G02. Open gaps: G70 and G71 (optional features only).

## Scope

The `SignedData` structure that all formats of this directory share: which fields it has, what is digested, what is signed and how it is encoded.
Where the structure is stored and which bytes of a file are digested is part of the format documents, for example [pe.md](pe.md).
Timestamps are in [timestamp.md](timestamp.md). Certificate selection, chain building and key storage are out of scope.

Conventions: hex bytes are DER unless said otherwise. *Derived* marks a statement that follows from the statements named with it.
*Choice* marks a decision of this project; it has no source, needs none and is not a claim about Windows.

## Sources

All opened on 2026-12-25.

| Key | Class | Source | Version, licence |
|---|---|---|---|
| [AUTHPE] | S1 | [Windows Authenticode Portable Executable Signature Format](http://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx) | 1.0, 2008. Copyrighted, facts restated only |
| [OSHARED] | S1 | [[MS-OSHARED] SpcIndirectDataContent](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-oshared/1537695a-28f0-4828-8b7b-d6dab62b8030) | page metadata 2025-11-13, Open Specification |
| [SDK] | S1 | `WinTrust.h`, `wincrypt.h` in [Microsoft.Windows.SDK.CPP 10.0.28000.3231](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP/10.0.28000.3231) | proprietary, only names, numbers and restated facts |
| [TS] | S1 | [Time Stamping Authenticode Signatures](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures) | page metadata 2026-07-17 |
| [SIGNTOOL] | S1 | [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) | page metadata 2026-11-20 |
| [WSS] | S1 | [WINTRUST_SIGNATURE_SETTINGS](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_signature_settings) | page metadata 2024-02-22 |
| [ROOT] | S1 | [Trusted Root Program requirements](https://learn.microsoft.com/en-us/security/trusted-root/program-requirements) | page metadata 2026-04-28. The page says that a GitHub repository supersedes it (not opened) |
| [ACTAGS] | S1 | [App Control event tags](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-tag-explanations) | page metadata 2025-02-24 |
| [SAC] | S1 | [Smart App Control signing](https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/code-signing-for-smart-app-control) | page metadata 2026-09-28 |
| [TRANSPLANT] | S2 | [microsoft/secureboot_objects authenticode_transplant.py](https://github.com/microsoft/secureboot_objects/blob/81b51ff1a4bcbba9f61464df6c2d9413b86f687d/scripts/authenticode_transplant.py) | commit 81b51ff1, BSD-2-Clause-Patent, Microsoft |
| [MUCRYPT] | supporting (Intel code, published by Microsoft) | [microsoft/mu_crypto_release CryptAuthenticode.c](https://github.com/microsoft/mu_crypto_release/blob/f9825a11141d814e33edea895e20b932191cc87e/OpensslPkg/Library/BaseCryptLib/Pk/CryptAuthenticode.c) | commit f9825a11, BSD-2-Clause-Patent. Published by Microsoft, file copyright Intel |
| [ARCADE] | S2 | [dotnet/arcade FileCatalog, CatalogMemberEncoder.cs](https://github.com/dotnet/arcade/blob/25a7bbd6d67312a4e8ac898e99d6a01a74ff1cd9/src/Microsoft.DotNet.Build.Tasks.FileCatalog/CatalogMemberEncoder.cs) | commit 25a7bbd6, MIT |
| [NETECDSA] | S2 | [dotnet/runtime CmsSignature.ECDsa.cs](https://github.com/dotnet/runtime/blob/da883dadc761378a65bb3deb28ec299082d2ccb6/src/libraries/System.Security.Cryptography.Pkcs/src/System/Security/Cryptography/Pkcs/CmsSignature.ECDsa.cs) | commit da883dad, MIT |
| [RFC2315], [RFC2985], [RFC5652], [RFC5753], [RFC5754], [RFC5758], [RFC8017] | S2 | rfc-editor.org: [2315](https://www.rfc-editor.org/rfc/rfc2315.txt), [2985](https://www.rfc-editor.org/rfc/rfc2985.txt), [5652](https://www.rfc-editor.org/rfc/rfc5652.txt), [5753](https://www.rfc-editor.org/rfc/rfc5753.txt), [5754](https://www.rfc-editor.org/rfc/rfc5754.txt), [5758](https://www.rfc-editor.org/rfc/rfc5758.txt), [8017](https://www.rfc-editor.org/rfc/rfc8017.txt) | PKCS #7 v1.5, PKCS #9 v2.0, CMS, ECDSA in CMS, SHA-2 in CMS, ECDSA with SHA-2, PKCS #1 v2.2 |
| [X690] | S2 | [ITU-T X.690](https://www.itu.int/ITU-T/studygroups/com17/languages/X.690-0207.pdf) | 07/2002 |
| [EXP-A] | EXP | Dumps of public signed files, see [Observations](#observations) | |
| [EXP-W] | EXP | Own experiments with images signed from this specification, with deliberate deviations, and by `signtool` 10.0.28000.3231; judged by `WinVerifyTrust` and `signtool verify` | Windows 11 build 26300.10253, 2026-12-26 |

## ASN.1 module

Tags are written out. Every tagged field is marked `IMPLICIT` or `EXPLICIT`. The module describes the encoding to produce; where it differs
from the printed text of a source, the difference is listed under [Contradictions](#contradictions-between-sources).

```asn1
ContentInfo ::= SEQUENCE {
    contentType  OBJECT IDENTIFIER,
    content      [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }

SignedData ::= SEQUENCE {
    version           INTEGER,                          -- 1
    digestAlgorithms  SET OF AlgorithmIdentifier,       -- exactly one
    contentInfo       ContentInfo,
    certificates      [0] IMPLICIT SET OF Certificate OPTIONAL,
    -- crls [1] is not used
    signerInfos       SET OF SignerInfo }               -- exactly one

SignerInfo ::= SEQUENCE {
    version                    INTEGER,                 -- 1
    issuerAndSerialNumber      SEQUENCE { issuer Name, serialNumber INTEGER },
    digestAlgorithm            AlgorithmIdentifier,
    authenticatedAttributes    [0] IMPLICIT SET OF Attribute,
    digestEncryptionAlgorithm  AlgorithmIdentifier,
    encryptedDigest            OCTET STRING,
    unauthenticatedAttributes  [1] IMPLICIT SET OF Attribute OPTIONAL }

Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF ANY }
AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }

SpcIndirectDataContent ::= SEQUENCE {
    data           SpcAttributeTypeAndOptionalValue,
    messageDigest  DigestInfo }

SpcAttributeTypeAndOptionalValue ::= SEQUENCE {
    type   OBJECT IDENTIFIER,
    value  ANY DEFINED BY type OPTIONAL }               -- no tag around the value

DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }

SpcLink ::= CHOICE {
    url      [0] IMPLICIT IA5String,
    moniker  [1] IMPLICIT SpcSerializedObject,
    file     [2] EXPLICIT SpcString }

SpcString ::= CHOICE {
    unicode  [0] IMPLICIT BMPString,                    -- UTF-16 big-endian
    ascii    [1] IMPLICIT IA5String }

SpcSerializedObject ::= SEQUENCE {
    classId         OCTET STRING,                       -- 16 bytes
    serializedData  OCTET STRING }

SpcSpOpusInfo ::= SEQUENCE {
    programName  [0] EXPLICIT SpcString OPTIONAL,
    moreInfo     [1] EXPLICIT SpcLink OPTIONAL }

SpcStatementType ::= SEQUENCE OF OBJECT IDENTIFIER
```

Sources of the module: [AUTHPE] for everything except the points named in SIG-14 and SIG-24 to SIG-26; [RFC2315] 6.6, 7, 9 for the PKCS #7 types.

## Algorithms and object identifiers

| Name | OID | Source |
|---|---|---|
| signedData | 1.2.840.113549.1.7.2 | [RFC2315] 14 |
| SPC_INDIRECT_DATA_OBJID | 1.3.6.1.4.1.311.2.1.4 | [SDK] `WinTrust.h`, [AUTHPE] |
| SPC_STATEMENT_TYPE_OBJID | 1.3.6.1.4.1.311.2.1.11 | [SDK] `WinTrust.h` |
| SPC_SP_OPUS_INFO_OBJID | 1.3.6.1.4.1.311.2.1.12 | [SDK] `WinTrust.h`, [AUTHPE] |
| SPC_INDIVIDUAL_SP_KEY_PURPOSE_OBJID | 1.3.6.1.4.1.311.2.1.21 | [SDK] `WinTrust.h` |
| SPC_COMMERCIAL_SP_KEY_PURPOSE_OBJID | 1.3.6.1.4.1.311.2.1.22 | [SDK] `WinTrust.h` |
| szOID_NESTED_SIGNATURE | 1.3.6.1.4.1.311.2.4.1 | [SDK] `WinTrust.h` |
| contentType | 1.2.840.113549.1.9.3 | [AUTHPE], [RFC2985] 5.3.1 |
| messageDigest | 1.2.840.113549.1.9.4 | [AUTHPE], [RFC2985] 5.3.2 |
| MD5 | 1.2.840.113549.2.5 | [SDK] `wincrypt.h` |
| SHA-1 | 1.3.14.3.2.26 | [AUTHPE] |
| SHA-256 / SHA-384 / SHA-512 | 2.16.840.1.101.3.4.2.1 / .2 / .3 | [SDK] `wincrypt.h`, [RFC5754] 2 |
| rsaEncryption | 1.2.840.113549.1.1.1 | [AUTHPE] |
| id-ecPublicKey | 1.2.840.10045.2.1 | [SDK] `wincrypt.h` `szOID_ECC_PUBLIC_KEY` |
| ecdsa-with-SHA256 / SHA384 / SHA512 | 1.2.840.10045.4.3.2 / .3 / .4 | [SDK] `wincrypt.h`, [RFC5758] 3.2 |

- **SIG-01** New signatures use SHA-256 or stronger. SHA-1 is deprecated for code signing. ([TS])
- **SIG-02** Validating SHA-384 and stronger needs Windows 11 or Windows 10 with the November 2022 update. ([SIGNTOOL])
- **SIG-03** *Choice:* the default is SHA-256. SHA-1 and MD5 are used only on explicit request.
- **SIG-04** The same digest algorithm is used in four places: `SignedData.digestAlgorithms`, `SignerInfo.digestAlgorithm`,
  `SpcIndirectDataContent.messageDigest.digestAlgorithm` and for the attributes that are signed. ([AUTHPE], sections SignedData, SignerInfo, SpcIndirectDataContent; [RFC2315] 9.4)
- **SIG-05** Digest algorithm identifiers are written with `NULL` parameters: `30 0D 06 09 60 86 48 01 65 03 04 02 01 05 00` for SHA-256.
  ([OSHARED] requires NULL for the identifier in `DigestInfo`; [ARCADE] writes NULL there; all three positions observed in [EXP-A] 1 to 4.)

## SignedData

- **SIG-10** The signature is a `ContentInfo` with content type signedData, whose content is a `SignedData`. ([RFC2315] 7, 9.1; [EXP-A] 1)
- **SIG-11** `version` is 1. ([AUTHPE])
- **SIG-12** `digestAlgorithms` has exactly one entry. It equals `SignerInfo.digestAlgorithm`. ([AUTHPE])
- **SIG-13** `contentInfo.contentType` is SPC_INDIRECT_DATA_OBJID and `content` holds an `SpcIndirectDataContent`. ([AUTHPE])
  Catalogs use another content, see [catalog.md](catalog.md).
- **SIG-14** The `SpcIndirectDataContent` SEQUENCE is placed directly into the `[0] EXPLICIT` content. It is not wrapped into an OCTET STRING, which
  is different from CMS. ([RFC2315] 7; [MUCRYPT] comment at the CmsVerify call: the content is a raw SEQUENCE, CMS would require an OCTET STRING; [EXP-A] 1 to 4)
- **SIG-15** `certificates` holds the signing certificate and the intermediate certificates of its chain. The root is normally left out. ([AUTHPE])
- **SIG-16** *Choice:* the complete chain including the root is embedded, and every certificate is embedded once. Windows accepts signatures with and without root. ([EXP-W])
  An intermediate certificate that is missing in the signature and unknown to the verifying system makes the signature invalid. ([EXP-W])
- **SIG-17** `crls` is not used. ([AUTHPE])
- **SIG-18** `signerInfos` has exactly one entry. ([AUTHPE]) More signatures are added by nesting, see [Nested signatures](#nested-signatures-optional).

### SET OF order

- **SIG-19** All `SET OF` values are written in DER order: encode each element completely (tag, length, content), sort the encodings ascending as unsigned
  byte strings, a shorter one is treated as if padded with `00` at the end. ([X690] 11.6; [RFC2315] 9.3 requires DER for the attributes that are digested)
  This applies to certificates, both attribute sets and the values inside an attribute. Certificates and signed attributes in DER order were observed in [EXP-A] 1 to 4.
- **SIG-20** *Derived from SIG-19:* elements with a shorter total length usually come first, because the length bytes are compared before the content.

## SpcIndirectDataContent

- **SIG-21** `data.type` and `data.value` identify the kind of file. Each format document gives both. ([AUTHPE])
- **SIG-22** `messageDigest.digest` is the digest of the file as the format document defines it. ([AUTHPE])
- **SIG-23** The class id `a6 b5 86 d5 b4 a1 24 66 ae 05 a2 17 da 8e 60 d6` is written as these 16 bytes if a `moniker` is used. ([AUTHPE]; [SDK] `SpcSerializedObjectAttributesClassId`)
- **SIG-24** `data.value` follows the OID without any tag of its own. (**GAP G01 (filled, EXP and S2)**: [EXP-A] 1 to 4; [ARCADE] `WriteSpcIndirectDataAttribute`)
- **SIG-25** `SpcPeImageData.file` is tagged `[0] EXPLICIT`. (**GAP G01 (filled, EXP)**: [EXP-A] 1 to 4, details in [pe.md](pe.md))
- **SIG-26** `SpcLink.file` is `[2] EXPLICIT` around `SpcString.unicode`, `[0] IMPLICIT`. An empty name is therefore `A2 02 80 00`. ([ARCADE]; [EXP-A] 1 to 4)

## SignerInfo

- **SIG-30** `version` is 1. ([AUTHPE])
- **SIG-31** `issuerAndSerialNumber` identifies the signing certificate. ([AUTHPE]) *Derived:* copy the encoded `issuer` and `serialNumber` bytes from the
  certificate instead of encoding them again, so that a comparison of the bytes succeeds.
- **SIG-32** `digestAlgorithm` equals the entry in `digestAlgorithms`. ([AUTHPE])

### Authenticated attributes

| Attribute | Value | Needed | Source |
|---|---|---|---|
| contentType | OID, equal to `contentInfo.contentType` | yes | [AUTHPE], [RFC2985] 5.3.1 |
| messageDigest | OCTET STRING, see SIG-34 | yes | [AUTHPE], [RFC2985] 5.3.2 |
| SpcSpOpusInfo | `SpcSpOpusInfo` | no | [AUTHPE] demands it; Windows does not, [EXP-W] |
| SpcStatementType | `SpcStatementType` | no | [SDK] `WinTrust.h`; [EXP-A] 1 to 4; [EXP-W] |

- **SIG-33** Every attribute above has exactly one value. ([RFC2985] 5.3.1, 5.3.2; for the others [EXP-A] 1 to 4)
- **SIG-34** `messageDigest` is the digest of the content octets of the `SpcIndirectDataContent`: the bytes after the tag and length bytes of its outer SEQUENCE.
  ([RFC2315] 9.3; [RFC2985] 5.3.2; recomputed in [EXP-A] 1 to 4)
- **SIG-35** The value of contentType is `06 0A 2B 06 01 04 01 82 37 02 01 04` for SpcIndirectDataContent. ([RFC2985] 5.3.1: it names the content type that is signed; [EXP-A] 1 to 4)
- **SIG-36** `SpcSpOpusInfo.programName` holds the description as `unicode`, `moreInfo` holds the web address as `url`. ([AUTHPE])
  Example: `A0 14 80 12 <18 bytes UTF-16BE>` and `A1 1A 80 18 <24 bytes ASCII>`. ([EXP-A] 1)
- **SIG-37** SignTool writes the attribute also without description and address, with an empty SEQUENCE `30 00`. ([EXP-A] 2)
  *Choice:* SigningServer has neither of them and leaves the attribute out. Windows accepts that, also without SpcStatementType. ([EXP-W])
- **SIG-38** `SpcStatementType` with the individual purpose is `30 0C 06 0A 2B 06 01 04 01 82 37 02 01 15`. ([EXP-A] 1 to 4)
  Microsoft signs its own files with "individual", so the value says nothing reliable about the signer. ([EXP-A] 1) *Choice:* leave the attribute out.
- **SIG-39** Further attributes are possible, for example the file metadata attributes 1.3.6.1.4.1.311.2.7.1 to .10, whose values are UTF-8 strings. ([SIGNTOOL]) They are not needed.
- **SIG-40** *Choice:* no signingTime attribute. No source lists it for the publisher signature, and the trusted time comes from the timestamp.

### Signature value

- **SIG-41** The signature covers the complete DER encoding of the authenticated attributes as `SET OF`. For the digest the first byte is `31`;
  in the `SignerInfo` the first byte is `A0`. Length and content bytes are the same. ([RFC2315] 9.3; [TRANSPLANT] L348-L352; verified in [EXP-A] 1, 3)
- **SIG-42** RSA: `digestEncryptionAlgorithm` is `30 0D 06 09 2A 86 48 86 F7 0D 01 01 01 05 00` (rsaEncryption, NULL). ([AUTHPE] names the OID; parameters from [EXP-A] 1 to 4)
- **SIG-43** RSA: the signature is RSASSA-PKCS1-v1_5. The padded value is a DER `DigestInfo` with the digest algorithm, NULL parameters and the digest from SIG-41.
  ([RFC2315] 9.4; [RFC8017] 8.2, 9.2; [RFC5754] 2, note, for NULL; decrypted and compared in [EXP-A] 1, 3)
- **SIG-44** `encryptedDigest` has the length of the RSA modulus. It is the big-endian value as PKCS #1 defines it. ([RFC8017] 8.2.1)
- **SIG-45** ECDSA: `digestEncryptionAlgorithm` is `30 0B 06 07 2A 86 48 CE 3D 02 01 05 00` (id-ecPublicKey, NULL), as SignTool writes it. ([EXP-W])
  Windows also accepts the `ecdsa-with-SHA*` OID that matches the digest algorithm, which CMS uses. ([RFC5753] 2.1.1; [RFC5758] 3.2; [NETECDSA]; [EXP-W])
- **SIG-46** ECDSA: `encryptedDigest` contains the DER encoding of `SEQUENCE { r INTEGER, s INTEGER }`. The fixed-size form of r and s, which .NET returns by default, is not a valid signature.
  ([RFC5753] 2.1.1; [NETECDSA] converts with `DsaIeeeToDer`; [EXP-W])

> **GAP G02 (filled, S2 and EXP):** Which algorithm identifier and signature encoding apply to ECDSA keys, and does Windows accept them?
> SIG-45 and SIG-46. SignTool signs with P-256 and P-384 keys this way, `WinVerifyTrust`, SignTool and PowerShell accept the result. ([EXP-W]) Other Windows components can have own rules, see below.

> **GAP G71 (open, optional):** Are RSASSA-PSS signatures accepted in Authenticode? No accepted source mentions them. *Choice:* do not produce them.

### Unauthenticated attributes

- **SIG-50** The field is left out if there is no timestamp and no nested signature. (the field is `OPTIONAL`, [RFC2315] 9.2)
- **SIG-51** Attributes that can appear: the timestamp ([timestamp.md](timestamp.md)) and nested signatures. They are not part of the signature and can be added later. ([RFC2315] 9.2; [TS])

## Building the signature

Input: file, format, signing certificate with chain, digest algorithm H, optional timestamp server.

1. Compute the file digest with H as the format document says. (SIG-22)
2. Encode the `SpcIndirectDataContent` in DER. (SIG-21 to SIG-26, SIG-05)
3. Compute H over its content octets. (SIG-34)
4. Encode the attributes contentType and messageDigest, sort them and wrap them as `31 <length> ...`. (SIG-19, SIG-33 to SIG-38)
5. Compute H over the result of step 4 including its tag and length. (SIG-41)
6. Sign the digest of step 5 with the private key. For RSA use PKCS #1 v1.5 padding. (SIG-43, SIG-46)
   *Choice:* verify the result with the public key of the certificate at once, which finds a key that does not belong to the certificate. (SIG-73)
   A remote signing service gets the digest of step 5 and the name of H, nothing else is needed. (*Derived*)
7. Optional: get a timestamp for the bytes of `encryptedDigest`. ([timestamp.md](timestamp.md))
8. Encode the `SignerInfo` with the attributes of step 4 under tag `A0`. (SIG-30 to SIG-45, SIG-50)
9. Encode `SignedData` with sorted certificates and the outer `ContentInfo`. (SIG-10 to SIG-19)

.NET: `System.Formats.Asn1.AsnWriter` with `AsnEncodingRules.DER` can write all structures; it sorts the elements when a `SET OF` is closed. ([ARCADE] relies on this, comment at `PushSetOf`)
`SignedCms` reads signatures with this form of the content, without OCTET STRING, and verifies them. (tests of SigningServer.Authenticode)

### Worked example

`SpcIndirectDataContent` of a PE file with SHA-256, 78 bytes, taken from [EXP-A] 1:

```text
30 4C                                        SpcIndirectDataContent
   30 17                                     data
      06 0A 2B 06 01 04 01 82 37 02 01 0F    type  1.3.6.1.4.1.311.2.1.15
      30 09                                  value SpcPeImageData, no tag around it
         03 01 00                            flags, empty bit string
         A0 04 A2 02 80 00                   file [0] EXPLICIT, SpcLink.file [2], unicode [0], empty
   30 31                                     messageDigest
      30 0D 06 09 60 86 48 01 65 03 04 02 01 05 00
      04 20 6D D1 28 79 E8 58 63 DB AF 42 EC B6 41 D6 26 03 9A 80 66 2F B9 D7 0F 29 5A 28 26 92 D8 55 62 F6
```

The messageDigest attribute is SHA-256 over the 76 bytes that start with `30 17`:
`58 2D 79 08 C7 43 4E 3D E6 81 7B 05 F1 DB C3 82 21 19 82 DD B5 4C C6 EF AA 78 EE 6F 19 D5 6D 01`.

## Nested signatures (optional)

Not implemented.

- **SIG-60** A second signature is stored as an unauthenticated attribute with OID 1.3.6.1.4.1.311.2.4.1 in the `SignerInfo` of the first one. ([SDK] `WinTrust.h`; [TRANSPLANT] `create_win_certificate_with_nested_signatures`)
- **SIG-61** The attribute value is the complete `ContentInfo` of the second signature as a SEQUENCE. It is not wrapped into an OCTET STRING. ([TRANSPLANT]; [EXP-A] 3)
- **SIG-62** The nested signature is a full signature of the same file: own file digest, own digest algorithm, own certificates and its own timestamp. ([EXP-A] 3: outer SHA-1, nested SHA-256, both digests correct for the file)
- **SIG-63** More than one nested signature: one attribute per signature, all in the first `SignerInfo`. ([TRANSPLANT])
- **SIG-64** Adding a nested signature keeps the outer signature and its timestamp valid, because only unauthenticated attributes change. (*Derived from SIG-41, SIG-51*)
- **SIG-65** Windows can verify a certain signature by index and can report the number of secondary signatures (Windows 8 and later). ([WSS]) `signtool sign /as` appends, `signtool verify /all` checks all. ([SIGNTOOL])
- **SIG-66** The observed nested signature has an additional signed attribute 1.2.840.113549.1.9.25.4 (PKCS #9 sequence number) with INTEGER 1. ([EXP-A] 3; name from [SDK] `szOID_PKCS_9_SEQUENCE_NUMBER`, syntax from [RFC2985] 5.3.5)

> **GAP G70 (open, optional):** Does Windows require the sequence number of SIG-66, and does it accept several nested signatures as several values of one attribute?
> Only relevant for an implementation of nesting.

## Validation and error cases

- **SIG-70** Windows trusts a signature only if the signing certificate has the code signing usage 1.3.6.1.5.5.7.3.3, or if no certificate of the chain has an extended key usage. ([AUTHPE], Certificate Processing)
  *Choice:* otherwise the signer logs a warning. The Windows signing functions do not refuse such certificates either. ([EXP-W])
- **SIG-71** The certificate is within its validity period; with a timestamp, the time of the timestamp counts. ([AUTHPE], Certificate Processing, Timestamp Processing)
  A signer refuses an expired certificate, like the Windows signing functions. ([EXP-W]) The timestamp is requested directly after this check.
- **SIG-72** With the lifetime signing usage 1.3.6.1.4.1.311.10.3.13 a timestamp does not extend the signature beyond the certificate. ([AUTHPE]; [SDK] `wincrypt.h`)
- **SIG-73** *Choice:* a missing intermediate certificate is reported as a warning, a public key that does not match the private key as an error.
- **SIG-74** *Choice:* to find out whether a file is signed, the reader only takes the digest of the file out of the `SpcIndirectDataContent`. The rest of the signature is not verified, that is the task of Windows.

## Verifying on Windows

`signtool verify /pa /v <file>` checks with the default Authenticode policy; `/all` includes nested signatures. ([SIGNTOOL])

## Contradictions between sources

| Topic | Sources | Used here |
|---|---|---|
| Tag of `SpcAttributeTypeAndOptionalValue.value` | [AUTHPE] and [OSHARED] print `[0] EXPLICIT`. [ARCADE] and all files of [EXP-A] have no tag | no tag (SIG-24) |
| Tag of `SpcPeImageData.file` | [AUTHPE] prints no tag. [EXP-A] shows `A0` | `[0] EXPLICIT` (SIG-25) |
| Parameters of `AlgorithmIdentifier` | [AUTHPE] and [OSHARED] print `[0] EXPLICIT`. [RFC2315] 6 and [EXP-A] have no tag | no tag |
| Digest algorithm parameters | [RFC5754] 2: generate without parameters. [OSHARED]: NULL. [EXP-A]: NULL | NULL (SIG-05) |
| contentType attribute | [AUTHPE] says that its value is the messageDigest OID. [RFC2985] and [EXP-A]: the content type | content type (SIG-35) |
| Length of the class id | [AUTHPE] says 10 bytes and prints 16. [SDK] has 16 | 16 (SIG-23) |
| Empty program name | [AUTHPE]: a zero-length string. [EXP-A] 2: field missing, `30 00` | `30 00` (SIG-37) |
| Only one unauthenticated attribute | [AUTHPE] (2008). [SDK] and [EXP-A] 3: also nested signatures | SIG-51 |
| ECDSA | [ROOT]: ECC is not supported for code signing. [ACTAGS]: ECC signatures return verification error 23. [SAC]: supports RSA and ECC certificates. [AUTHPE] lists RSA and DSA only | SIG-45. The Authenticode policy of `WinVerifyTrust` accepts ECDSA ([EXP-W]); App Control was not tested |

## Observations

[EXP-A]: public files, read with an ASN.1 dump. Nothing was executed and no Windows is needed. The certificate table starts at the given file offset, the PKCS#7 data 8 bytes later.

| No. | File | SHA-256 | Table |
|---|---|---|---|
| 1 | `lib/net9.0/System.Text.Json.dll` of [System.Text.Json 9.0.0](https://www.nuget.org/packages/System.Text.Json/9.0.0) | `10b55b0ffd9f265358786d802dfb8dd82fc4110bb54517491027adea720e5675` | 0x94400 |
| 2 | [node.exe 22.12.0 win-x64](https://nodejs.org/dist/v22.12.0/win-x64/node.exe) | `b3b117a08ee61efee09e6fd523ab33c0c018da1b570bde08e4fd914dc1170ed6` | 0x4EF8E00 |
| 3 | [nuget.exe 3.5.0](https://dist.nuget.org/win-x86-commandline/v3.5.0/nuget.exe) | `399ec24c26ed54d6887cde61994bb3d1cada7956c1b19ff880f06f060c039918` | 0x40DC00 |
| 4 | [npp.8.7.1.Installer.exe](https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7.1/npp.8.7.1.Installer.exe) | `17964529838f304d71015d133e47531f3cf1ec5171d7222023e190c7025c1553` | 0x6265E0 |

Repeat with: `tail -c +$((0x94400+9)) System.Text.Json.dll > sig.der; openssl asn1parse -inform DER -in sig.der -i`

Checked for all four files: structure and tags, NULL parameters, DER order of certificates and signed attributes, messageDigest recomputed, PE digest recomputed.
Checked for 1 and 3: RSA value opened with the public key; the block contains a `DigestInfo` with NULL parameters and the digest of the attributes with tag `31`.

## Gaps

| Id | State | Effect |
|---|---|---|
| G01 | filled (EXP, S2) | none |
| G02 | filled (S2, EXP) | App Control may still refuse ECDSA, see [Contradictions](#contradictions-between-sources) |
| G70 | open, optional | nested signatures only |
| G71 | open, optional | RSASSA-PSS is not produced |
