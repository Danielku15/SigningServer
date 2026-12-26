# Timestamps

**Status: complete** for both protocols: RFC 3161 and the older Authenticode protocol.
Open gaps: none that block an implementation. G72 (optional).

## Scope

Requesting a timestamp for an existing Authenticode signature, checking the answer and storing it in the signature.
The signature itself is specified in [signature.md](signature.md). Building and checking the certificate chain is out of scope.

Conventions: hex bytes are DER. *Derived* marks a statement that follows from the statements named with it.
*Choice* marks a decision of this project; it has no source, needs none and is not a claim about Windows.
"Signature value" means the content bytes of `SignerInfo.encryptedDigest`, without tag and length.

## Sources

All opened on 2026-12-25.

| Key | Class | Source | Version, licence |
|---|---|---|---|
| [TS] | S1 | [Time Stamping Authenticode Signatures](https://learn.microsoft.com/en-us/windows/win32/seccrypto/time-stamping-authenticode-signatures) | page metadata 2026-07-17 |
| [AUTHPE] | S1 | [Windows Authenticode Portable Executable Signature Format](http://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx) | 1.0, 2008. Copyrighted, facts restated only |
| [SDK] | S1 | `WinTrust.h`, `wincrypt.h` in [Microsoft.Windows.SDK.CPP 10.0.28000.3231](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP/10.0.28000.3231) | proprietary, only names and numbers |
| [SIGNTOOL] | S1 | [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) | page metadata 2026-11-20 |
| [RFC3161] | S2 | [RFC 3161, Time-Stamp Protocol](https://www.rfc-editor.org/rfc/rfc3161.txt) | August 2001 |
| [RFC5816] | S2 | [RFC 5816, ESSCertIDv2 update for RFC 3161](https://www.rfc-editor.org/rfc/rfc5816.txt) | |
| [RFC2315] | S2 | [RFC 2315, PKCS #7 v1.5](https://www.rfc-editor.org/rfc/rfc2315.txt) | |
| [RFC2985] | S2 | [RFC 2985, PKCS #9 v2.0](https://www.rfc-editor.org/rfc/rfc2985.txt) | |
| [MUTS] | supporting (Intel code, published by Microsoft) | [microsoft/mu_crypto_release CryptTs.c](https://github.com/microsoft/mu_crypto_release/blob/f9825a11141d814e33edea895e20b932191cc87e/OpensslPkg/Library/BaseCryptLib/Pk/CryptTs.c) | commit f9825a11, BSD-2-Clause-Patent, published by Microsoft |
| [NETTS] | S2 | [dotnet/runtime Rfc3161TimestampRequest.cs](https://github.com/dotnet/runtime/blob/da883dadc761378a65bb3deb28ec299082d2ccb6/src/libraries/System.Security.Cryptography.Pkcs/src/System/Security/Cryptography/Pkcs/Rfc3161TimestampRequest.cs) | commit da883dad, MIT |
| [NUGETTS] | S2 | [NuGet.Client Rfc3161TimestampProvider.cs](https://github.com/NuGet/NuGet.Client/blob/b9583fa8e2a75ef624c8a351c0e6057012ef7b03/src/NuGet.Core/NuGet.Packaging/Signing/Timestamp/Rfc3161TimestampProvider.cs) | commit b9583fa8, Apache-2.0, .NET Foundation |
| [EXP-A] | EXP | public signed files, see [signature.md](signature.md#observations) | |
| [EXP-T] | EXP | requests to two public servers, see [Observations](#observations) | |

## Which protocol

- **TS-01** RFC 3161 with SHA-256 is recommended. The older protocol gives weaker guarantees. ([TS])
- **TS-02** Both protocols timestamp the signature value, not the file. ([TS]; [RFC3161] appendix A)
- **TS-03** A signature has one timestamp attribute. ([AUTHPE], unauthenticatedAttributes) *Choice:* timestamps are requested only while a file is signed. An old timestamp disappears together with the signature that is replaced.
- **TS-04** The timestamp is an unauthenticated attribute, so it can be added at any time after signing without changing the signature. ([TS])
- **TS-05** *Choice:* signatures with SHA-1 get a timestamp of the older protocol, all others one of RFC 3161. SHA-1 signatures are made for old systems, which do not always know RFC 3161.

| | RFC 3161 | Older protocol |
|---|---|---|
| Attribute | 1.3.6.1.4.1.311.3.3.1 | 1.2.840.113549.1.9.6 |
| Attribute value | `ContentInfo` of the token | `SignerInfo` of the timestamp server |
| Certificates of the server | stay inside the token | are added to `SignedData.certificates` |
| Digest algorithm | chosen by the client | chosen by the server |
| Body of request and answer | DER | base64 of DER |

## RFC 3161

### Request

```asn1
TimeStampReq ::= SEQUENCE {
    version         INTEGER,                      -- 1
    messageImprint  SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING },
    reqPolicy       OBJECT IDENTIFIER OPTIONAL,
    nonce           INTEGER OPTIONAL,
    certReq         BOOLEAN DEFAULT FALSE,
    extensions      [0] IMPLICIT Extensions OPTIONAL }
```

- **TS-10** The layout is the one above. `version` is 1. ([RFC3161] 2.4.1)
- **TS-11** `hashedMessage` is the hash of the signature value. ([RFC3161] appendix A; [MUTS] hashes the content of `enc_digest`; recomputed in [EXP-A] 1 to 4)
- **TS-12** The hash algorithm of the timestamp is chosen independently of the file digest. ([SIGNTOOL]: `/fd` and `/td` are separate options) *Choice:* use the algorithm of the signature.
- **TS-13** `nonce` is a random number that is used once; the RFC gives 64 bits as an example. If it is sent, the answer has to contain the same number. ([RFC3161] 2.4.1)
  *Choice:* always send 16 random bytes, with the highest bit of the first byte cleared and its lowest bit set. Then the INTEGER is positive and has one valid DER form, and comparing bytes is enough.
  ([NUGETTS] `EnsureValidNonce` and [NETTS] normalise for the same reason)
- **TS-14** `certReq` is TRUE (`01 01 FF`). Otherwise the server must not send its certificate, and the timestamp cannot be checked from the file alone. ([RFC3161] 2.4.1; [NUGETTS] requests the certificates)
- **TS-15** `reqPolicy` and `extensions` are left out. A server has to refuse a request with an extension that it does not know. ([RFC3161] 2.4.1)

Example with SHA-256 and a 16 byte nonce, 77 bytes ([EXP-T]):

```text
30 4B
   02 01 01
   30 31  30 0D 06 09 60 86 48 01 65 03 04 02 01 05 00
          04 20 BC 8B EA BC 74 65 7D F1 6E 09 2F 8A 0D F0 27 F4 8F A7 42 F5 2D 84 6C A0 6D D8 BD C5 33 04 53 FE
   02 10 33 AC 2D E0 BD 14 8C B6 82 65 AB 22 E5 EB AD 9B
   01 01 FF
```

### HTTP

- **TS-16** HTTP POST with `Content-Type: application/timestamp-query`. The body is the DER request, without base64. ([RFC3161] 3.4) *Choice:* send `Cache-Control: no-cache` as in TS-42.
- **TS-17** The answer has the content type `application/timestamp-reply`, and the body is the DER answer. ([RFC3161] 3.4)
  The same section also writes `application/timestamp-response`. *Choice:* do not check the content type of the answer, parse the body.
- **TS-18** An HTTP status other than success means that there is no answer. ([RFC3161] 3.4: an answer or an HTTP error)

### Answer

```asn1
TimeStampResp ::= SEQUENCE {
    status          SEQUENCE { status INTEGER, statusString SEQUENCE OF UTF8String OPTIONAL, failInfo BIT STRING OPTIONAL },
    timeStampToken  ContentInfo OPTIONAL }
```

The client checks in this order:

1. **TS-20** `status` is 0 (granted) or 1 (granted with modifications). Every other value is an error; report `statusString` and `failInfo`.
   ([RFC3161] 2.4.2; [NETTS] `ProcessResponse`)
   Bits of `failInfo`: 0 bad algorithm, 2 bad request, 5 bad data format, 14 time not available, 15 policy, 16 extension, 17 additional information not available, 25 system failure. ([RFC3161] 2.4.2)
2. **TS-21** The token is a signedData `ContentInfo` with one signer. Its content type is 1.2.840.113549.1.9.16.1.4, and the content is an OCTET STRING with a DER `TSTInfo`. ([RFC3161] 2.4.2)
3. **TS-22** `TSTInfo.version` is 1. ([RFC3161] 2.4.2; [NETTS])
4. **TS-23** `TSTInfo.messageImprint` has the hash algorithm and the hash of the request. ([RFC3161] 2.2, 2.4.2)
5. **TS-24** `TSTInfo.nonce` exists and equals the nonce of the request. ([RFC3161] 2.4.1, 2.4.2)
6. **TS-25** The certificate of the signer is in the token. ([RFC3161] 2.4.1; [NETTS] `ValidateResponse`)
7. **TS-26** The signed attribute SigningCertificate or SigningCertificateV2 names this certificate. ([RFC3161] 2.4.2; [RFC5816] 2.2.1 for the second version)
8. **TS-27** The signature of the token is valid. ([RFC3161] 2.2)
9. **TS-28** The certificate has the extended key usage 1.3.6.1.5.5.7.3.8, only this one and critical. ([RFC3161] 2.3; [AUTHPE], Timestamp Processing)
10. **TS-29** `genTime` is within the validity of the certificate of the server ([NUGETTS] `ValidateTimestampCms`) and of the signing certificate ([AUTHPE], Timestamp Processing; checked before the request, SIG-71 of [signature.md](signature.md)).
    `genTime` is UTC and may have fractions of a second. ([RFC3161] 2.4.2)

If one check fails, the token is rejected. ([RFC3161] 2.2)

.NET: `Rfc3161TimestampRequest.ProcessResponse` does the checks TS-20 to TS-26 ([NETTS]), `Rfc3161TimestampToken.VerifySignatureForData` the remaining ones for the certificate of the server. The tests of SigningServer.Authenticode cover TS-20, TS-23, TS-28 and TS-29.

### Storing

- **TS-30** The attribute has the OID 1.3.6.1.4.1.311.3.3.1 (`06 0A 2B 06 01 04 01 82 37 03 03 01`). ([SDK] `szOID_RFC3161_counterSign`; [MUTS])
- **TS-31** It has one value, the `timeStampToken` of the answer as SEQUENCE. It is not wrapped into an OCTET STRING, and the outer `TimeStampResp` is dropped. ([MUTS] passes the value directly to the token parser; [EXP-A] 1 to 4)
- **TS-32** The bytes of the token are copied unchanged. *Derived:* encoding it again could change signed bytes.
- **TS-33** The certificates of the server stay in the token. They are not added to `SignedData.certificates`. ([EXP-A] 1, 2, 4: the outer set contains only the two certificates of the publisher chain)

The RFC uses another OID, 1.2.840.113549.1.9.16.2.14, for the same construct ([RFC3161] appendix A). Authenticode uses the one in TS-30.

## Older Authenticode protocol

### Request

```asn1
TimeStampRequest ::= SEQUENCE {
    countersignatureType  OBJECT IDENTIFIER,      -- 1.3.6.1.4.1.311.3.2.1
    attributes            Attributes OPTIONAL,    -- never sent
    content               ContentInfo }           -- data, with the signature value as OCTET STRING
```

- **TS-40** The layout is the one above. `attributes` is not used. ([TS], Time Stamp Request)
- **TS-41** `content` has the content type data (1.2.840.113549.1.7.1). The content is the signature value in an OCTET STRING. ([TS]; data is an OCTET STRING, [RFC2315] 8)
- **TS-42** HTTP 1.1 POST with `Content-Type: application/octet-stream` and `Cache-Control: no-cache`; `Content-Length` should be sent. The body is the base64 text of the DER request, without line breaks. ([TS]; [EXP-T])

Example for a signature value of 256 bytes. The request is 295 bytes long, then base64 is applied. ([EXP-T])

```text
30 82 01 23
   06 0A 2B 06 01 04 01 82 37 03 02 01
   30 82 01 13
      06 09 2A 86 48 86 F7 0D 01 07 01
      A0 82 01 04
         04 82 01 00 <256 bytes signature value>
```

### Answer

- **TS-43** The answer has `Content-Type: application/octet-stream`. The body is base64 text of a signedData `ContentInfo` without an outer status structure. ([TS], Time Stamp Response)
- **TS-44** The base64 text can contain line breaks inside and at the end. ([EXP-T]: one server breaks lines with CR LF, the other ends with a single LF) *Choice:* ignore white space and trailing zero bytes.
- **TS-45** Check: the content type is data, and the content equals the signature value that was sent. ([TS]: the ContentInfo is identical to the one received)
- **TS-46** Check: the only `SignerInfo` has the signed attributes contentType (data), signingTime and messageDigest. messageDigest is the digest of the signature value with `SignerInfo.digestAlgorithm`.
  ([AUTHPE], Authenticode Timestamp; [RFC2985] 5.3.6; recomputed in [EXP-A] 3 and [EXP-T])
- **TS-47** The server chooses the digest algorithm; it can be SHA-256 or SHA-384. ([EXP-T])
- **TS-48** Check: the signature of the `SignerInfo` is valid, the certificate is part of the answer and has the usage 1.3.6.1.5.5.7.3.8, and signingTime is within the validity of both certificates. ([AUTHPE], Timestamp Processing)
- **TS-49** There is no nonce. TS-45 binds the answer to the request. (*Derived from TS-40, TS-45*) An error is only visible as an HTTP error or as a body that cannot be parsed.

### Storing

- **TS-50** The attribute has the OID 1.2.840.113549.1.9.6 (counterSignature). Its value is the `SignerInfo` of the answer as SEQUENCE, bytes unchanged. The content of the answer is discarded. ([TS]; [AUTHPE]; [RFC2985] 5.3.6; [EXP-A] 3)
- **TS-51** All certificates of the answer are added to `SignedData.certificates` of the publisher signature. The root is not required. ([AUTHPE], Authenticode Timestamp; [EXP-A] 3: the outer set holds four certificates, and the countersignature verifies with one of them)
- **TS-52** Afterwards the set is sorted again, without duplicates. (SIG-19 and SIG-16 of [signature.md](signature.md))

## Errors and repeated requests

- **TS-60** SignTool reports a failed timestamp as a warning. ([SIGNTOOL], `/t`, `/tr`) *Choice:* this project treats it as an error, and the file stays unsigned.
- **TS-61** No accepted source gives numbers for timeouts and repeats. *Choice:* 30 s timeout and up to 6 attempts. The first pause is 0.5 seconds, and each one is 0.5 seconds longer than the one before. Public servers answer parallel requests with HTTP 429 now and then.
  Repeat after connection errors, HTTP 5xx and 429, a `failInfo` of time not available or system failure, and answers that cannot be parsed. Do not repeat after other rejections or a failed check of the hash.
- **TS-62** Every attempt uses a new nonce. ([RFC3161] 2.4.1: it is generated only once)

## Removing

Not implemented, see TS-03.

- **TS-63** Remove the attribute. For the older kind also remove the certificates that only the countersignature needs. (*Derived from TS-50, TS-51*) The signature stays valid. (TS-04)

## Verifying on Windows

`signtool verify /pa /v <file>` shows the timestamp; `/tw` warns if there is none. ([SIGNTOOL])

## Contradictions between sources

| Topic | Sources | Used here |
|---|---|---|
| Where the certificates go in the older protocol | [TS] says at the end that they are copied into Certificates "as an unauthenticated attribute". [AUTHPE] and [EXP-A] 3: the `certificates` field | `certificates` field (TS-51) |
| OID of signingTime | [TS] prints 1.2.840.113549.9.5 at one place and 1.2.840.113549.1.9.5 at another. [RFC2985], [SDK]: the second | 1.2.840.113549.1.9.5 |
| Content type of the RFC 3161 answer | [RFC3161] 3.4 writes `timestamp-reply` and `timestamp-response`. [EXP-T]: `timestamp-reply` | not checked (TS-17) |

## Observations

[EXP-T], 2026-12-25: requests with a made-up signature value of 256 bytes (SHA-512 of the ASCII text `example`, repeated four times). No Windows involved.

| Server | Protocol | Result |
|---|---|---|
| `http://timestamp.digicert.com` | older | HTTP 200, `application/octet-stream`, base64 with CR LF line breaks, digest SHA-256, 3 certificates |
| `http://timestamp.sectigo.com` | older | HTTP 200, `application/octet-stream`, base64 in one line with LF at the end, digest SHA-384, 3 certificates |
| `http://timestamp.digicert.com` | RFC 3161 | HTTP 200, `application/timestamp-reply`, status 0, nonce returned |

Repeat with: `openssl ts -query -digest <hex> -sha256 -cert -out q.tsq`, then
`curl -H "Content-Type: application/timestamp-query" --data-binary @q.tsq http://timestamp.digicert.com -o r.tsr`, then `openssl ts -reply -in r.tsr -text`.

## Gaps

> **GAP G72 (open, optional):** `wincrypt.h` also defines 1.3.6.1.4.1.311.3.3.2 (`szOID_RFC3161v21_counterSign`) and .3 (`szOID_RFC3161v21_thumbprints`).
> What are they, and does any Windows version need them? They were not seen in the examined files. An implementation does not write them.
