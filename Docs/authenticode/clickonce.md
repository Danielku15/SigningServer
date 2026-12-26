# ClickOnce manifests (application, vsto, manifest)

**Status: complete** for RSA keys and SHA-256. SigningServer signs single manifests; updating the hashes of a deployment is described, but not implemented.
Open gaps: G94 and G95, both about the behaviour of ClickOnce clients with unusual input.

## Scope

Signing deployment manifests (`.application`, `.vsto`) and application manifests (`.manifest`), including the update of file hashes, and removing the signatures.
The signatures are XML signatures. The PKCS#7 profile of [signature.md](signature.md) is used only inside timestamps ([timestamp.md](timestamp.md)) and for the files that a manifest references ([pe.md](pe.md)).
Side-by-side ("fusion") manifests have the same extension `.manifest` but are not ClickOnce manifests and are out of scope.

*Derived* marks a statement that follows by logic or calculation from the statements named with it. *Choice* marks a decision of this project; it is not a claim about Windows.

## Sources

All opened on 2026-12-25. Page numbers of [OSCO] are PDF pages.

| Key | Class | Source | Version, licence |
|---|---|---|---|
| [OSCO] | S1 | [[MS-OSCO] Office Server ClickOnce Manifest Structure](https://officeprotocoldoc.z19.web.core.windows.net/files/MS-OSCO/[MS-OSCO]-210720.pdf) | v20210720. The notice permits copies for implementations and distribution of portions and code samples in documentation of an implementation |
| [MANSIGN] | S2 | [dotnet/msbuild mansign2.cs](https://github.com/dotnet/msbuild/blob/a7b6af355f101427db71fe56264a6663444654b2/src/Tasks/ManifestUtil/mansign2.cs) | commit a7b6af35, MIT. The code that signs manifests in Visual Studio builds |
| [SECUTIL] | S2 | [dotnet/msbuild SecurityUtil.cs](https://github.com/dotnet/msbuild/blob/a7b6af355f101427db71fe56264a6663444654b2/src/Tasks/ManifestUtil/SecurityUtil.cs), [Util.cs](https://github.com/dotnet/msbuild/blob/a7b6af355f101427db71fe56264a6663444654b2/src/Tasks/ManifestUtil/Util.cs) | same |
| [SIGNCLI] | S2 | [dotnet/sign mansign2.cs](https://github.com/dotnet/sign/blob/175a96f6978da33f70bda8e66a402d84a0af502a/src/Sign.Core/Native/mansign2.cs) | commit 175a96f6, MIT |
| [SIGNALG] | S2 | [dotnet/sign ClickOnce Signing Algorithm](https://github.com/dotnet/sign/blob/175a96f6978da33f70bda8e66a402d84a0af502a/docs/specs/ClickOnce-Signing-Algorithm.md), [ClickOnce and VSTO Signing](https://github.com/dotnet/sign/blob/175a96f6978da33f70bda8e66a402d84a0af502a/docs/clickonce-signing.md) | same. Describes the order of the steps |
| [RUNTIME] | S2 | [dotnet/runtime AssemblyNameHelpers.StrongName.cs](https://github.com/dotnet/runtime/blob/da883dadc761378a65bb3deb28ec299082d2ccb6/src/libraries/System.Private.CoreLib/src/System/Reflection/AssemblyNameHelpers.StrongName.cs#L11), [X500NameEncoder.cs](https://github.com/dotnet/runtime/blob/da883dadc761378a65bb3deb28ec299082d2ccb6/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X500NameEncoder.cs#L30) | commit da883dad, MIT |
| [ARCADE] | S2 | [dotnet/arcade StrongName.props](https://github.com/dotnet/arcade/blob/1b0bf138e804a844e1bfb062f8ea6f52106845d7/src/Microsoft.DotNet.Arcade.Sdk/tools/StrongName.props) | commit 1b0bf138, MIT |
| [PUBID] | S1 | [publisherIdentity element](https://learn.microsoft.com/en-us/visualstudio/deployment/publisheridentity-element-clickonce-deployment?view=vs-2022) | 2024-03-11 |
| [DEPEND] | S1 | [dependency element](https://learn.microsoft.com/en-us/visualstudio/deployment/dependency-element-clickonce-deployment?view=vs-2022) | opened version |
| [DEPLOY] | S1 | [deployment element](https://learn.microsoft.com/en-us/visualstudio/deployment/deployment-element-clickonce-deployment?view=vs-2022) | opened version |
| [SIGELEM] | S1 | [Signature element](https://learn.microsoft.com/en-us/visualstudio/deployment/signature-element-clickonce-deployment?view=vs-2022) | opened version |
| [MAGE] | S1 | [Mage.exe](https://learn.microsoft.com/en-us/dotnet/framework/tools/mage-exe-manifest-generation-and-editing-tool) | opened version |
| [RESIGN] | S1 | [How to: Re-sign application and deployment manifests](https://learn.microsoft.com/en-us/visualstudio/deployment/how-to-re-sign-application-and-deployment-manifests?view=vs-2022) | opened version |
| [NAMESTR] | S1 | [CertNameToStr](https://github.com/MicrosoftDocs/sdk-api/blob/656e9656bfaef34dd29cd7ee9e1146aec17e924c/sdk-api-src/content/wincrypt/nf-wincrypt-certnametostra.md) | documentation source, commit 656e9656 |
| [TSCTX] | S1 | [CRYPT_TIMESTAMP_CONTEXT](https://github.com/MicrosoftDocs/sdk-api/blob/656e9656bfaef34dd29cd7ee9e1146aec17e924c/sdk-api-src/content/wincrypt/ns-wincrypt-crypt_timestamp_context.md) | same |
| [XMLDSIG], [EXCC14N] | S2 | W3C [XML Signature](http://www.w3.org/TR/2002/REC-xmldsig-core-20020212/), [Exclusive XML Canonicalization 1.0](http://www.w3.org/TR/2002/REC-xml-exc-c14n-20020718/) | W3C Recommendations, 2002-02-12 and 2002-07-18. Referenced by [OSCO] |
| [RFC3161], [RFC3279], [RFC5280], [RFC6931] | S2 | [3161](https://www.rfc-editor.org/rfc/rfc3161.txt), [3279](https://www.rfc-editor.org/rfc/rfc3279.txt), [5280](https://www.rfc-editor.org/rfc/rfc5280.txt), [6931](https://www.rfc-editor.org/rfc/rfc6931.txt) | |

[OSCO] describes the manifests of Office customizations (`.vsto`). [SIGNALG] treats `.vsto` and `.application` with one algorithm, and [MANSIGN] makes no difference between them.

Supporting only, never the basis of a statement: relic `lib/appmanifest`.

## File layout

A deployment consists of three levels. Each level contains the hashes of the level below, so the order of signing is fixed.

```
App.application             deployment manifest   -> hash of the application manifest file
  App.exe.manifest          application manifest  -> hashes of the payload files
    App.exe, App.dll, ...   payload, maybe stored as App.exe.deploy
```

- **CO-01** The root element of both manifests is `assembly` in the namespace `urn:schemas-microsoft-com:asm.v1`. Its child `assemblyIdentity` (same namespace) names the manifest and has the attribute `publicKeyToken`. [OSCO] 2.1.1.3, p. 14-16; [MANSIGN] L403, L514
- **CO-02** A deployment manifest has the element `deployment` in `urn:schemas-microsoft-com:asm.v2` and one dependency: the application manifest. [OSCO] 2.1.1.3.3, p. 16; [SIGNALG], "Deployment-manifest input"
- **CO-03** The kind of manifest can be decided by content, not by extension. `assembly` with `asm.v2:deployment` is a deployment manifest; `assembly` with `asm.v2:entryPoint` is an application manifest ([OSCO] 3.2 shows this element).
  *Choice:* both are signed in the same way, so the signer accepts every `assembly` with an `assemblyIdentity` and `publicKeyToken` (CO-25).
  [SIGNALG] also demands that the type is determined from the content.
- **CO-04** The signed manifest has at the end of `assembly`, in this order: `publisherIdentity` (`asm.v2`) and `Signature` (`http://www.w3.org/2000/09/xmldsig#`). [OSCO] 2.1.1.3.3, p. 16; [MANSIGN] L415, L1014

Structure of the signature:

```
assembly
  ...
  publisherIdentity  name, issuerKeyHash
  Signature  Id="StrongNameSignature"                        strong name signature, over the manifest
    SignedInfo, SignatureValue
    KeyInfo  Id="StrongNameKeyInfo"
      KeyValue / RSAKeyValue
      msrel:RelData
        r:license                                            licence
          r:grant
            as:ManifestInformation  Hash, Description, Url
              as:assemblyIdentity
            as:SignedBy
            as:AuthenticodePublisher / as:X509SubjectName
          r:issuer
            Signature  Id="AuthenticodeSignature"            publisher signature, over the licence
              SignedInfo, SignatureValue
              KeyInfo:  KeyValue / RSAKeyValue, X509Data
              Object / as:Timestamp                          optional
```

- **CO-05** This structure: [OSCO] 2.3 and 2.4, p. 50-76; [MANSIGN] L637-L1014

| Prefix | Namespace |
|---|---|
| none, in both `Signature` elements | `http://www.w3.org/2000/09/xmldsig#` |
| `msrel` | `http://schemas.microsoft.com/windows/rel/2005/reldata` |
| `r` | `urn:mpeg:mpeg21:2003:01-REL-R-NS` |
| `as` | `http://schemas.microsoft.com/windows/pki/2005/Authenticode` |

## Algorithms

- **CO-10** Keys must be RSA. [MANSIGN] L684, L932. The documentation demands at least 2048 bits. [DEPEND], `publicKeyToken`
- **CO-11** Algorithm identifiers: SHA-1 column [OSCO] p. 55-57 and [MANSIGN] L324; SHA-256 column [MANSIGN] L322, [SIGNCLI] L309

| Element | SHA-256 | SHA-1 (old) |
|---|---|---|
| `SignatureMethod` | `http://www.w3.org/2000/09/xmldsig#rsa-sha256` | `http://www.w3.org/2000/09/xmldsig#rsa-sha1` |
| `DigestMethod` | `http://www.w3.org/2000/09/xmldsig#sha256` | `http://www.w3.org/2000/09/xmldsig#sha1` |
| `CanonicalizationMethod` | `http://www.w3.org/2001/10/xml-exc-c14n#` | the same |

- **CO-12** The two SHA-256 identifiers are not the standard names for these algorithms (`http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` and `http://www.w3.org/2001/04/xmlenc#sha256`, [RFC6931]). Use the identifiers of the table. In .NET they must be registered with `CryptoConfig.AddAlgorithm` before `SignedXml` accepts them. [MANSIGN] L278. *Choice:* `SignedInfo` always has the same form, so the implementation creates it as text and does not use `SignedXml`.
- **CO-13** SHA-1 is needed only for applications that target .NET Framework 4.0 or older; newer versions use SHA-256. SHA-384 and SHA-512 are not supported by ClickOnce. [SECUTIL] Util.cs L198, SecurityUtil.cs L631. *Choice:* always use SHA-256 for both signatures and all file hashes, as [SIGNALG] does.
- **CO-14** `SignatureValue` is the RSA signature with PKCS#1 v1.5 padding over the canonical `SignedInfo`, most significant byte first, in base64. *Derived* from the algorithm name; confirmed with test vector 2
- **CO-15** Digests and `DigestValue` are base64 in normal byte order. Only the `Hash` attribute (CO-52) and the public key token (CO-23) are reversed. [SECUTIL] Util.cs L232; test vector 1

## Values to compute

### Public key token

- **CO-20** `publicKeyToken` of a manifest is computed from the RSA public key that makes the strong name signature. [OSCO] 2.3, p. 50, and 2.5.2, p. 77
- **CO-21** Public key structure `K`, all numbers little-endian: [OSCO] 2.5.2.2, p. 78

| Offset | Bytes | Value |
|---|---|---|
| 0 | 1, 1, 2 | `06`, `02`, `00 00` |
| 4 | 4 | `00 24 00 00` |
| 8 | 4 | `52 53 41 31` (`RSA1`) |
| 12 | 4 | key length in bits, for example `00 08 00 00` for 2048 |
| 16 | 4 | public exponent, for example `01 00 01 00` |
| 20 | key length / 8 | modulus, least significant byte first |

  [OSCO] prints the bytes for 2048 bit at offset 12 as fixed. *Derived:* it is the key length, as the keys in [ARCADE] show, which have 1024 bits and `00 04 00 00` there.
- **CO-22** Strong name key `P` = `00 24 00 00`, `04 80 00 00`, length of `K` as 4 byte number, `K`. [RUNTIME] L46 (4 byte length at offset 8, header of 12 bytes); first 8 bytes [OSCO] 2.5.2.3, p. 78. See "Contradictions" for the length field
- **CO-23** Token = the last 8 bytes of SHA-1(`P`) in reversed order, as 16 hex digits. [OSCO] 2.5.2.1, p. 77; [RUNTIME] L11. SHA-1 is used here also in SHA-256 signatures
- **CO-24** *Choice:* write lower-case digits. The schema permits both. [OSCO] p. 17
- **CO-25** `assemblyIdentity` must already have the attribute `publicKeyToken`; its value is replaced. If the attribute is missing, signing fails. [MANSIGN] L520, L563

### Publisher identity

- **CO-30** `publisherIdentity` has `name`, the subject of the signing certificate (CO-40 to CO-46), and `issuerKeyHash`. [PUBID]; [OSCO] 2.1.2.3.6, p. 21; [MANSIGN] L447
- **CO-31** `issuerKeyHash` is the SHA-1 hash of the public key of the certificate authority that issued the signing certificate. Input is the value of `subjectPublicKey` in the issuer certificate without tag and length. [OSCO] 2.1.2.3.6, p. 21-22
- **CO-32** The value of a BIT STRING starts with one byte that counts unused bits. This byte is not part of the input either. For an RSA key the input is exactly the DER encoded `RSAPublicKey` (`SEQUENCE { modulus, publicExponent }`), which [RFC3279] 2.3.1 defines as the content of the field. Confirmed with test vector 3
- **CO-33** Text form: 40 lower-case hex digits in normal byte order. Test vector 3
- **CO-34** For a self-signed certificate the issuer key is its own key. Test vector 3
- **CO-35** *Choice:* take the issuer certificate from the configured chain. If it is not available, stop with an error. Do not use the key identifier of the authority key identifier extension instead: it often is the same hash, but [RFC5280] 4.2.1.1 permits other values.
- **CO-36** `publisherIdentity` is at the end of `assembly`, in front of the signature. [MANSIGN] L430-L458. *Choice:* an existing element is removed with the signature, and a new one is added.

> **GAP G94 (open):** What does Windows do if the issuer certificate is not available when signing, and do ClickOnce clients check `issuerKeyHash`? [OSCO] p. 77 demands the check for Office. Effect: none, because CO-35 stops in this case.

### Name strings

`name` of `publisherIdentity` and `X509SubjectName` contain the same string. [OSCO] 2.5.2, p. 77

- **CO-40** The name parts are written in reversed order of the certificate, `keyword=value`, separated by comma and space. [OSCO] 2.5.3.4, p. 80; [MANSIGN] L447 uses `X500DistinguishedName.Name`, which reverses the order: [X500DistinguishedName.cs L55](https://github.com/dotnet/runtime/blob/da883dadc761378a65bb3deb28ec299082d2ccb6/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X500DistinguishedName.cs#L55)
- **CO-41** Keywords: [OSCO] 2.5.3.4, p. 81; [NAMESTR] confirms `S` for 2.5.4.8 instead of the usual `ST`

| OID | Keyword | OID | Keyword | OID | Keyword |
|---|---|---|---|---|---|
| 2.5.4.3 | `CN` | 2.5.4.8 | `S` | 2.5.4.5 | `SERIALNUMBER` |
| 2.5.4.7 | `L` | 2.5.4.9 | `STREET` | 0.9.2342.19200300.100.1.25 | `DC` |
| 2.5.4.10 | `O` | 2.5.4.12 | `T` | 2.5.4.13 | `Description` |
| 2.5.4.11 | `OU` | 2.5.4.42 | `G` | 2.5.4.17 | `PostalCode` |
| 1.2.840.113549.1.9.1 | `E` | 2.5.4.43 | `I` | 2.5.4.18 | `POBox` |
| 2.5.4.6 | `C` | 2.5.4.4 | `SN` | 2.5.4.20 | `Phone` |

- **CO-42** Other types: `OID.` followed by the dotted number. [OSCO] p. 82; [RUNTIME] X500NameEncoder.cs L156
- **CO-43** A value is enclosed in `"` if it is empty, starts or ends with white space, or contains one of `, + = " < > # ;` or a line feed. Consecutive spaces alone are no reason. [NAMESTR]; [RUNTIME] X500NameEncoder.cs L30, L136
- **CO-44** A `"` inside the value is doubled. [RUNTIME] X500NameEncoder.ManagedDecode.cs, comment and code in the loop; [NAMESTR]. [OSCO] differs, see "Contradictions"
- **CO-45** Several attributes in one name part are joined with ` + `. [RUNTIME] X500NameEncoder.cs L62. Not needed for normal certificates
- **CO-46** *Choice:* use `X509Certificate2.Subject`. It takes the keywords from the operating system or from a table of the runtime, so test it against CO-41 before use on other systems than Windows. The keyword `S`, not `ST`, matters most.

### Manifest hash

- **CO-50** The manifest hash is the hash of the exclusive canonical form (without comments) of the whole manifest *without* the strong name `Signature` element, but with the final `publicKeyToken` and `publisherIdentity`. [MANSIGN] L357-L374, L569; [OSCO] 2.5.3, p. 79
- **CO-51** It is equal to the digest in the strong name signature, because the enveloped signature transform removes the same element. *Derived;* confirmed with test vector 1
- **CO-52** `Hash` of `ManifestInformation` is the manifest hash in reversed byte order as lower-case hex digits. Test vector 1; [SIGNCLI] L938 (loop from the end to the start)

> **GAP G95 (open):** Do ClickOnce clients check `Hash`, and do they reject the normal byte order? [MANSIGN] L1021 writes the normal order when it is built for .NET, and the reversed order when it is built for .NET Framework. Effect: none if CO-52 is used, which agrees with [OSCO], [SIGNCLI] and the .NET Framework build.

## Reading a manifest

1. **CO-60** Parse the file as XML with white space preserved. White space is part of the hash. [MANSIGN] L573; [SECUTIL] SecurityUtil.cs L716
2. **CO-61** Do not resolve external entities. *Choice.* [SECUTIL] ignores document type definitions.
3. **CO-62** Find `asm.v1:assembly/ds:Signature`. If it does not exist, the manifest is unsigned. [MANSIGN] L466
4. To validate: [OSCO] 2.5.2 and 2.5.3, p. 77-80
   1. verify the strong name signature with the key in its `RSAKeyValue`;
   2. compare the token of this key with `publicKeyToken` in `assemblyIdentity`;
   3. take the `license` element as an XML document of its own and verify its signature with the key of the signing certificate; `RSAKeyValue` must have the same key;
   4. compare the subject with `X509SubjectName` and with `name`, and the issuer key with `issuerKeyHash`;
   5. compare `Hash` with the manifest hash;
   6. verify the certificate chain and the timestamp. The certificate needs the key usage code signing or no extended key usage at all.

## Digest calculation

Both signatures use one `Reference` with `URI=""` and the transforms *enveloped signature* and *exclusive canonicalization*, in this order. [OSCO] p. 56-57; [MANSIGN] L715-L735, L982-L997

| Signature | Document | Signed element removed by the transform |
|---|---|---|
| strong name | the manifest | the outer `Signature` |
| publisher | the `license` element as a document of its own, without `RelData` | the inner `Signature` |

- **CO-70** For each: canonicalize the document without the signature element, hash it, put the hash into `DigestValue`; canonicalize `SignedInfo`, hash and sign it, put the result into `SignatureValue`. [OSCO] 2.3.1.3; [MANSIGN] L738, L1007
- **CO-71** `SignedInfo` contains no white space between its elements when it is signed. Test vector 2; *Derived:* `SignedXml` creates it that way. White space added later would break the signature.
- **CO-72** `KeyInfo` of the strong name signature is not covered by any digest of that signature. [MANSIGN] L999. The timestamp can therefore be added before the licence is embedded, and the publisher signature stays valid because the timestamp is inside its own `Signature` element.
- **CO-73** The attribute `xmlns` that is copied to `as:assemblyIdentity` does not appear in the canonical form, because no element or attribute there uses the default namespace. [EXCC14N]. The empty elements and the prefixes of the licence do not have to be the ones shown above for a valid signature, but keep them: they are the form that Windows tools write. *Choice*

## Signing one manifest

Input: manifest, certificate with RSA key and chain, optional timestamp server. The same key makes both signatures: [SECUTIL] SecurityUtil.cs L727-L736.

1. Remove an existing `ds:Signature` child of `assembly`. [MANSIGN] L357
2. Set `publicKeyToken` (CO-20 to CO-25). [MANSIGN] L362
3. Set `publisherIdentity` (CO-30 to CO-36). [MANSIGN] L371
4. Compute the manifest hash (CO-50).
5. Create the licence. [MANSIGN] L637-L678
   - `ManifestInformation`: `Hash` (CO-52), `Description` and `Url`, both empty if not given.
   - `as:assemblyIdentity`: all attributes of the manifest's `assemblyIdentity`, with the new token.
   - `SignedBy`: empty.
   - `X509SubjectName`: name string of the certificate (CO-40).
   - `issuer`: empty.
6. Sign the licence (CO-70). `KeyInfo` contains `RSAKeyValue`, then `X509Data` with the certificate chain without the root, one `X509Certificate` per certificate. Set `Id="AuthenticodeSignature"` on the result and add it to `issuer`. [MANSIGN] L682-L748, L1100; [OSCO] p. 75
7. Add the timestamp if requested (next section). [MANSIGN] L751
8. Put the licence into `<msrel:RelData>`. [MANSIGN] L757
9. Sign the manifest (CO-70). `KeyInfo` has `Id="StrongNameKeyInfo"` and contains `RSAKeyValue`, then `RelData`. Set `Id="StrongNameSignature"` on the result and add it as the last child of `assembly`. [MANSIGN] L975-L1014; [OSCO] p. 54, 58
10. Save without changing white space. [SECUTIL] SecurityUtil.cs L716, L763. *Choice:* the file is not changed before both signatures are complete.

- **CO-80** `Modulus` and `Exponent` are base64 of the unsigned big-endian numbers without leading zero bytes, for example `AQAB`. [XMLDSIG] 4.0.1; test vector 2 uses such values

## Timestamp

- **CO-90** The timestamp covers the bytes of the `SignatureValue` of the *publisher* signature, after base64 decoding. [OSCO] 2.4.3.3.10, p. 73-74; [MANSIGN] L767-L826
- **CO-91** It is stored as base64 text in `<Object><as:Timestamp>...</as:Timestamp></Object>`. `Object` is in the XML signature namespace and is the last child of the publisher `Signature`. [MANSIGN] L916-L923; [OSCO] p. 69
- **CO-92** Two kinds are in use:

| Kind | Content of `Timestamp` | Source |
|---|---|---|
| RFC 3161 | the time-stamp token, a DER encoded CMS `ContentInfo`. Not the whole response with its status | [MANSIGN] L767-L839; [TSCTX] `pbEncoded`; [RFC3161] 2.4.2 |
| legacy | a DER encoded PKCS#7 `SignedData` whose content (type data, 1.2.840.113549.1.7.1) is the decoded signature value | [OSCO] p. 73-74 |

- **CO-93** RFC 3161 is tried first with SHA-256, a nonce, and the request for certificates. The legacy form is only a fallback. [MANSIGN] L777, L809, L872-L914. *Choice:* support RFC 3161 only.
- **CO-94** The nonce must come back unchanged. An integer with leading zero bytes is shortened by DER. *Choice:* generate it as a positive number without a leading zero byte. [MANSIGN] L794-L807 explains the problem.
- **CO-95** The timestamp certificate must have the extended key usage 1.3.6.1.5.5.7.3.8. [OSCO] 2.5.3.3, p. 80

Requests and validation are in [timestamp.md](timestamp.md).

## Signing a deployment

Not implemented. A manifest is signed alone, its entries are taken as they are.

- **CO-100** Order: payload files, then the application manifest, then the deployment manifest. [SIGNALG]; [RESIGN]
- **CO-101** A manifest entry for a file is `dependency/dependentAssembly` with `dependencyType="install"` or `file`, both in `asm.v2`. The path is in `codebase` or `name`, relative to the manifest. `dependencyType="preRequisite"` entries are not part of the deployment. [OSCO] p. 20 and example 3.2; [SIGNALG]
- **CO-102** For each entry: `size` = length of the file in bytes; `hash/DigestValue` = base64 hash of all bytes of the file; `hash/DigestMethod` = identifier of CO-11; `hash/Transforms` = one `Transform` with `urn:schemas-microsoft-com:HashTransforms.Identity`, which does not change the bytes. [OSCO] 2.1.2.3.4, p. 20, 2.5.1, p. 77; [SECUTIL] Util.cs L199; [DEPEND]
- **CO-103** Every file must have a hash, otherwise the manifest cannot be signed. [SIGELEM]
- **CO-104** The hash of the application manifest in the deployment manifest covers the file *after* signing. The `assemblyIdentity` in this entry must equal the identity of the signed application manifest, including the new `publicKeyToken`. [SIGNALG], step "Signing the application manifest changes its signed bytes"
- **CO-105** If a payload assembly has changed its identity, update its `assemblyIdentity` too. [SIGNALG]
- **CO-106** With `mapFileExtensions="true"` in `deployment`, the payload files are stored with the additional extension `.deploy`. The manifests contain the names without it. The extension is not removed from a name that has it in the manifest itself. Hashes are not affected, because the content is the same. [DEPLOY]; [OSCO] p. 19; [SIGNALG]
- **CO-107** Search a payload file first in the directory of the application manifest, then in the directory of the deployment manifest. [SIGNALG]
- **CO-108** *Choice:* refuse paths that leave the deployment directory. [SIGNALG] has the same rule for its working copy.
- **CO-109** Several copies of a deployment manifest can exist (for example one in the version directory). Copy the signed file to all places. [RESIGN]
- **CO-110** `setup.exe` next to the deployment manifest is not referenced by the manifests. It is signed as a normal PE file at any time. [SIGNALG]
- **CO-111** Use the same certificate for both manifests. [SIGNALG], "Re-signing responsibilities"

Steps:

1. Read the deployment manifest, find the application manifest through its only dependency.
2. Read the application manifest, find all payload files. Stop if one is missing.
3. Sign the selected payload files ([pe.md](pe.md) and others).
4. Update `size`, `hash` and identities in the application manifest, then sign it.
5. Update `size`, `hash` and identity of the entry in the deployment manifest, then sign it.
6. Copy the results back together, so that no half-signed deployment remains. *Choice*

If a manifest is signed alone, its entries are taken as they are. Signing only the application manifest makes every deployment manifest invalid that refers to it. [SIGNALG]

## Removing the signature

- **CO-120** *Derived* (CO-04, CO-62): remove `ds:Signature` and `asm.v2:publisherIdentity` from `assembly`. White space around them can stay.
- **CO-121** *Choice:* leave `publicKeyToken` unchanged. The old value is not known, and the attribute is required (CO-25).
- **CO-122** Removing the signature of an application manifest changes the file, so CO-104 applies to its deployment manifest.

## Validation and error cases

| Case | Handling | Source |
|---|---|---|
| Certificate without RSA key | reject | CO-10 |
| `assembly/assemblyIdentity` or `publicKeyToken` missing | reject | [MANSIGN] L404, L515-L523 |
| Issuer certificate not available | reject | CO-35 |
| Timestamp server fails | reject, do not write an untimestamped result | *Choice* |

## Test vectors

All values are from the example files in [OSCO] chapter 3 or from [ARCADE] and were recomputed for this document.

**1. Reversed manifest hash.** Deployment manifest, [OSCO] p. 84. `DigestValue` of the strong name signature: `HffV8wZDgFWlf2qTe5BLbjG2Fmo=`

| | |
|---|---|
| decoded | `1df7d5f306438055a57f6a937b904b6e31b6166a` |
| reversed | `6a16b6316e4b907b936a7fa555804306f3d5f71d` |
| `Hash` printed in the licence of the same file | `6a16b6316e4b907b936a7fa555804306f3d5f71d` |

**2. Canonical SignedInfo and signature.** The canonical form of `SignedInfo` for SHA-1 is this text without line breaks and without the indentation; `...` is the digest value:

```
<SignedInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>
<SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"></SignatureMethod>
<Reference URI=""><Transforms>
<Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></Transform>
<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform></Transforms>
<DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"></DigestMethod>
<DigestValue>...</DigestValue></Reference></SignedInfo>
```

| Signature in the deployment manifest | `DigestValue` | SHA-1 of the canonical `SignedInfo` |
|---|---|---|
| strong name | `HffV8wZDgFWlf2qTe5BLbjG2Fmo=` | `4b5f82e3e0b5d62271f8e47b3414421c81a8f53a` |
| publisher | `K/VSW7AqnTijU4lOgquOt+t6rZI=` | `a7cc95b63522f5e7d444d11c7fa87b5789ad4eeb` |

Both hashes are equal to the hashes inside the printed `SignatureValue` fields, decrypted with the printed `Modulus` and `Exponent` (all read as big-endian numbers). This confirms CO-14, CO-71 and CO-80.
The `DigestValue` fields themselves cannot be recomputed, because the names and the line breaks in the document were edited.

**3. Issuer key hash.** The certificate printed on p. 85 is self-signed.

| Input | SHA-1 |
|---|---|
| `RSAPublicKey` (content of the BIT STRING without the unused bits byte) | `9c928594208093ebb2e5ef59a0741d206f531315` |
| whole `SubjectPublicKeyInfo` | `6c6bfe4ac7675f525474f74a5285587004e29ccd` |
| `issuerKeyHash` printed in the example | `9c928594208093ebb2e5ef59a0741d206f531315` |

**4. Public key token.** `MicrosoftAspNetCorePublicKey` in [ARCADE] is a strong name key `P` of 160 bytes: header `00240000 04800000 94000000` (length 148), then `K` with 1024 bits.
SHA-1(`P`) = `ae11ed9067738e18130d62ee60aedd293879b9ad`, token `adb9793829ddae60`, which is the token given for this key in [StrongName.targets](https://github.com/dotnet/arcade/blob/1b0bf138e804a844e1bfb062f8ea6f52106845d7/src/Microsoft.DotNet.Arcade.Sdk/tools/StrongName.targets#L50).
`MicrosoftPublicKey` gives `b03f5f7f11d50a3a` in the same way.

## How to verify the result on Windows

```
mage -Verify App.exe.manifest
mage -Verify App.application
```

`-Verify` checks that a manifest is signed correctly ([MAGE]). Then install the application from a web server or a file share: this also checks file hashes, the identity of the application manifest and the trust in the publisher. For `.vsto` files, install the Office add-in.
As a comparison, sign the same input with `mage -Sign` and compare the element structure and all values that do not depend on the time.

## Contradictions in the sources

- **Length field of the strong name key.** [OSCO] 2.5.2.3 prints 8 bytes for "Size of Public Key". [RUNTIME] reads 4 bytes. All keys in [ARCADE] have 4 bytes, and only this form gives their published tokens. Use 4 bytes.
- **Token in the [OSCO] example.** `b066060cc54477c1` does not belong to the printed key with either form (4 bytes: `f55df92ecb515e42`, 8 bytes: `78614606ae9cf0c5`). The document says that the values in the example have to be updated. Do not use it as a test vector.
- **Byte order of `Hash`.** [MANSIGN] differs between its two builds, see G95.
- **Algorithms.** [OSCO] permits only SHA-1. [MANSIGN], [SIGNCLI] and [MAGE] (`-Algorithm sha256RSA`) use SHA-256. This document follows the newer code.
- **Canonicalization.** The example in [SIGELEM] uses `http://www.w3.org/TR/2001/REC-xml-c14n-20010315`. [OSCO] demands exclusive canonicalization, and [MANSIGN] writes it. Use exclusive canonicalization.
- **Quotes in names.** [OSCO] p. 82 encloses a value that contains `"` in single quotes, and lists the single quote as a reason for quoting. [NAMESTR] and [RUNTIME], which copies the behaviour of Windows, use double quotes and double the character, and do not treat the single quote specially. Only names with quotes are affected.
- **Publisher identity.** [PUBID] says that the element is required for signed manifests. [MANSIGN] L367 writes it only if a certificate is given; a manifest with a strong name signature alone has none. This project always signs with a certificate.

## Gaps

| Id | State | Effect on an implementer |
|---|---|---|
| G94 | open | none, missing issuer certificates are rejected |
| G95 | open | none, the reversed byte order has the better sources |
