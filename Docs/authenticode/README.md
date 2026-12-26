# Authenticode without Windows APIs

`SigningServer.Authenticode` and `SigningServer.ClickOnce` create and remove signatures with managed code only. This folder specifies the formats.
The specifications document and justify the implementation: a rule in the code has a statement here, and every statement has a source.

| Document | Content | Code |
|---|---|---|
| [signature.md](signature.md) | The PKCS#7 signature shared by all formats, certificates, hash and key algorithms | `SigningServer.Authenticode/Signatures` |
| [timestamp.md](timestamp.md) | RFC 3161 and older Authenticode timestamps | `SigningServer.Authenticode/Timestamps` |
| [pe.md](pe.md) | exe, dll, sys, arx and other PE images | `SigningServer.Authenticode/Formats/PortableExecutable*.cs` |
| [catalog.md](catalog.md) | cat: signing existing catalogs, creating catalogs | `SigningServer.Authenticode/Formats/CatalogFormat.cs` |
| [cabinet.md](cabinet.md) | cab | `SigningServer.Authenticode/Formats/Cabinet*.cs` |
| [installer.md](installer.md) | msi, including the compound file parts that are needed | `SigningServer.Authenticode/Formats/InstallerFormat.cs`, `SigningServer.Authenticode/CompoundFiles` |
| [powershell.md](powershell.md) | ps1, psm1 | `SigningServer.Authenticode/Formats/PowerShell*.cs` |
| [app-package.md](app-package.md) | appx, msix and bundles, also encrypted | `SigningServer.Authenticode/Formats/AppPackageFormat.cs`, `SigningServer.Authenticode/Formats/EncryptedAppPackageFormat.cs`, `SigningServer.Authenticode/AppPackages`, `SigningServer.Authenticode/Catalogs` |
| [clickonce.md](clickonce.md) | ClickOnce manifests | `SigningServer.ClickOnce` |
| [sources.md](sources.md) | Index from the code to public sources of each rule | |

No format needs the Windows APIs anymore.
Not implemented, although described: nested signatures, page hashes, changing the timestamp of an existing signature, and updating the hashes in ClickOnce manifests.

## Origin of the knowledge

The original Windows DLLs were analysed during the development of the code. It is not a clean-room implementation.
The specifications were written separately, from public sources and own experiments only, according to the following rules.
[sources.md](sources.md) shows for each rule in the code where it is publicly known from.

## Rules for the specifications

1. Every normative statement has an id (`PE-12`) and at least one source. No source, no statement.
2. Accepted sources, best first:
   - **S1** Microsoft specification, documentation, SDK header, sample or patent
   - **S2** code published by Microsoft or the .NET Foundation under an open licence; RFCs and other standards.
     It has to be written by that organisation: code of third parties that it only redistributes is *supporting*
   - **S3** public statement by a Microsoft employee
   - **EXP** documented experiment of this project: the document names the method, the Windows or tool version and the result. The recordings are not part of this repository.
     Reading public files signed by others counts, if their hashes are recorded
3. Other open source projects and papers are listed as *supporting* only. They never carry a statement alone.
4. Never used as source: decompiled or disassembled code, leaked source code, and projects that are based on either.
5. Facts are restated in own words. Quotes are short and marked. No tables or text blocks are copied from copyrighted documents.
6. A question that no accepted source answers is marked in place with an id, as **GAP G60 (open)**. When a source is found, the marker becomes **GAP G60 (filled, S1)**
   and points to the statement that answers it.
7. Statements marked *Choice* are decisions of this project.
