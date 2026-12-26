# Breaking Changes

This document tries to list out breaking changes between versions 

## 2.x.x -> 3.0.0

* Certificates now can have a name attached for logging and reporting purposes via `CertificateName`, this should be set for all certificates.
* Previously certificates had only one username+password pair to be selected. For more fine-grained access control and auditing purposes, every certificate defines now the credentials in a `Credentials` list in the configuration.
* `.exe`, `.dll`, `.sys`, `.arx`, `.cat`, `.cab`, `.msi`, `.ps1`, `.psm1`, `.appx`, `.msix`, `.appxbundle`, `.msixbundle`, `.eappx`, `.emsix`, `.eappxbundle` and `.emsixbundle` files are now signed without the Windows APIs. The signatures are the same as before (`.msi`, `.appx`, `.msix`, `.eappx` and `.emsix` files get another internal layout), with these differences:
    * Files count as already signed if they have a signature for their current content. Windows is not asked anymore whether it trusts the certificate. Files with an expired or incomplete certificate chain, which were signed again without asking before, now need the request to overwrite the signature.
    * Signing fails if the private key does not belong to the certificate. Previously this resulted in an invalid signature.
    * If no timestamp can be obtained, the file is left unsigned.
    * ECDSA certificates can be used. Previously the signatures were invalid.
    * DSA certificates are not supported anymore.
    * PowerShell scripts in UTF-16 without byte order mark are rejected.
    * App packages whose files were changed after the package was created are rejected. Previously they could be signed, but not installed.
* The project `SigningServer.MsSign` was removed.
* The standalone client signs all supported files of a directory. Previously it only signed files which were specified directly and ignored directories.
* App packages can be signed without a timestamp server.
* ClickOnce manifests are signed without the Windows APIs. They always use SHA-256, also for certificates with a SHA-1 signature, and timestamps are only requested with RFC 3161. Previously the older protocol was tried as well if this failed.
