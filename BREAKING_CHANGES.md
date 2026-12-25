# Breaking Changes

This document tries to list out breaking changes between versions 

## 2.x.x -> 3.0.0

* Certificates now can have a name attached for logging and reporting purposes via `CertificateName`, this should be set for all certificates.
* Previously certificates had only one username+password pair to be selected. For more fine-grained access control and auditing purposes, every certificate defines now the credentials in a `Credentials` list in the configuration.

## 3.1.0 -> next version

* `.jar` and `.aab` files are now timestamped if a timestamp server is configured. The server needs to be reachable, otherwise signing these files fails.
* `.jar` and `.aab` files are now signed with `SHA-384` and `SHA-512` if requested. Previously `SHA-256` was used instead.
* `.apk` files which only have a v2 or v3 signature are now detected as already signed (except debug builds). To sign them again the client has to request overwriting the signature.
