# `jarsigner` and `apksigner` 
This document tries to document a bit the specifics of the signing of Android and Java applications. 

There are two file formats and signing tools are used normally to sign such applications: 

* `.apk` Represents an Android application package which can be installed. They can be signed with `apksigner` from the Android SDK.
* `.aab` Represents an Android Bundle but it is treated special by Android. It is not considered the final APK sent to the Apps via the store. Google dynamically delivers the files required from the app to the client. Therefore it does not have a full APK signing but Google does the APK level signing when delivering them to the user. AAB files are signed just like Jars which is equal to a "v1 signature scheme". Officially `apksigner` cannot be used to sign AAB files, the normal JDK `jarsigner` is used. 
* `.jar` are simple Java applications (or libraries) which also support signing. The JDK ships a `jarsigner` tool to do this signing.

## ApkSigner Behavior 

Documentation about APK signing is documented here: https://source.android.com/docs/security/features/apksigning

The following points describe how `apksigner` behaves for scenarios where no explicit settings from outside are supplied and what manual options are available. 

* `apksigner` claims to use uses the AndroidManifest.xml embedded in the APK to load the minimum SDK version for the app. But actually internally it rather applies all signature schemes to the APK but unsupported ones are simply not verified. The `apksigner` has no logic to disable/enable signature schemes dynamically based on the SDK version. 
* The v1 signature scheme digest algorithm is automatically determined based on the min-sdk-version and the certificate used:
    * RSA certificates and min-sdk-version < 18: SHA-1
    * RSA certificates and min-sdk-version >= 18: SHA-256
    * DSA certificates and min-sdk-version < 21: SHA-1
    * DSA certificates and min-sdk-version >= 21: SHA-256
    * ECDSA certificates and min-sdk-version < 18: Leads to an error as ECDSA is only supported with SDK >= 18
    * ECDSA certificates and min-sdk-version >= 18: SHA-256
    * If multiple certificates are used, SHA-256 wins over SHA-1
* The v2 signature scheme digest algorithm is automatically determined based on the certificate used:
    * RSA certificates with modulo bits <= 3072 bits: SHA-256
    * RSA certificates with modulo > 3072 bits: SHA-512
    * DSA certificates: SHA-256
    * ECDSA certificates with key size <= 256 bits: SHA-256
    * ECDSA certificates with key size > 256 bits: SHA-512
* The v3 signature scheme digest algorithm is automatically determined based on the certificate used:
    * RSA certificates with modulo bits <= 3072 bits: SHA-256
    * RSA certificates with modulo > 3072 bits: SHA-512
    * DSA certificates: SHA-256
    * ECDSA certificates with key size <= 256 bits: SHA-256
    * ECDSA certificates with key size > 256 bits: SHA-512
* The v4 signature scheme digest algorithm is partly bases on the v2 or v3 and additionally uses always SHA-256 signatures
* There are options to manually override which signature schemes should be used. 
* There are options to control the minimum and maximum SDK versions instead of loading it from the AndroidManifest.xml
* The digest algorithm on APK signing is not configurable and most settings are determined automatically from the keys and SDK version. 

## JarSigner Behavior

Documentation about JAR signing is documented here: https://docs.oracle.com/javase/tutorial/deployment/jar/signindex.html

Documentation about the `jarsigner` tool is here: https://docs.oracle.com/en/java/javase/17/docs/specs/man/jarsigner.html

The following points describe how `jarsigner` behaves for scenarios where no explicit settings from outside are supplied and what manual options are available. 


* The documentation above shows that the `jarsigner` behaves similar to the `apksigner` in terms of default selection of digest algorithms but has more variations on the hash sizes used but generally SHA-256 or higher are available. 
* There are command line options available to determine legacy algorithms which are considered harmful: `jdk.jar.disabledAlgorithms` and `jdk.security.legacyAlgorithms`.
* There is a CLI option `-digestalg` which controls the digest algorithm used for the entries. `SHA-256` is the default if nothing is supplied.

## Signing Server Conclusion

* `.apk` files are signed with an own implementation based on the source code of `apksigner`. The signatures are tested to be identical to the ones of `apksigner`.

* `.jar` and `.aab` files are signed with an own implementation following the [JAR specification](https://docs.oracle.com/en/java/javase/21/docs/specs/jar/jar.html#signed-jar-file). The result is tested against `jarsigner`.

* The `v1` signature scheme is the standard JAR signing mechanism, but `apksigner` only implements the parts needed for Android: it has no timestamps and only supports `SHA-1` (legacy and deprecated) and `SHA-256`.

As a result Signing Server implements this behavior: 

* `.apk`
    * The signature schemes v1, v2, v3 and v4 are always created, like `apksigner` does by default. No options can be supplied to change this. The v4 signature is provided as additional `.idsig` file.
    * The min-sdk-version is read from the `AndroidManifest.xml` and no manual option is available to define something different. Therefore it is required to have the file in the APK.
    * No manual selection of the digest algorithm is possible. Any provided input as part of signing requests is ignored and the default digest algorithm selection of `apksigner` is used.
    * Only the certificate itself is embedded and no intermediate certificates, as Android does not validate certificate chains.
    * Uncompressed native libraries are aligned to 16 KB, other uncompressed files to 4 bytes.
    * All existing signatures are replaced when a signed file is signed again. The automatic v2 and v3 signatures of debug builds are ignored when checking whether a file is already signed.
    * If the certificate was changed, the previous certificates can be configured (`AndroidRotation`). The new certificate is then used on Android 13 and newer (scheme v3.1), and the oldest one on all other versions.
    * APKs with 65535 or more files or a size of 4 GB are rejected, as Android can't verify their signature.
    * Everything else which differs from `apksigner` is listed in the [comparison](#comparison-with-apksigner) below.
* `.aab`
    * For simplicity reasons they will be treated exactly like `.jar` files. 
* `.jar`
    * `SHA-1`, `SHA-256`, `SHA-384` and `SHA-512` can be selected for the digests and the signature. If no or an unknown algorithm is provided `SHA-256` will be used.
    * RSA, ECDSA and DSA certificates are supported.
    * The intermediate certificates are embedded, so that Java can validate the certificate. They have to be available in the certificate store of the system or for download. The root certificate is not embedded.
    * The signature is timestamped if a timestamp server is configured. Otherwise the signature might not be trusted anymore once the certificate expires. If no timestamp can be obtained, the signing fails.
    * All existing signatures are replaced when a signed file is signed again.
    * If `.apk` files are renamed to `.jar` they will be treated like JARs and no auto detection for APK signing will happen.

## Comparison with `apksigner`

This section compares Signing Server with `apksigner` of the Android SDK Build-Tools 37.0.0, the latest release as of December 2026.
Signing with a single certificate is on par, including the change to a new certificate. Special signing modes and the commands which do not sign are missing.

### Signature Schemes

| Scheme | First Android version | Signing Server |
|---|---|---|
| v1 (JAR signing) | all | Yes |
| v2 | 7.0 (API level 24) | Yes |
| v3 | 9 (API level 28) | Yes |
| v3.1 (certificate rotation) | 13 (API level 33) | Yes |
| v3.2 (hybrid signature with a classical and a post-quantum key) | 17 (API level 37) | No |
| v4 and v4.1 (separate `.idsig` file) | 11 (API level 30), v4.1: 13 (API level 33) | Yes |
| Source stamp | - | No, existing stamps are removed |

The scheme v4.2 adds hybrid signatures to the `.idsig` file. It is under development in the source code of `apksigner` but not part of a release yet, and not supported by Signing Server either.

### Signing Options

| Feature | `apksigner` options | Signing Server |
|---|---|---|
| RSA, ECDSA and DSA keys | `--ks`, `--key` | Yes, with the same algorithms. Keys in HSMs and remote keys can be used directly |
| Certificate rotation | `--lineage`, `--next-signer` | Yes, through `AndroidRotation`. The lineage can be provided or is created automatically |
| Start of the rotation | `--rotation-min-sdk-version` | Yes, API level 28 or 33 and higher |
| Alignment of native libraries | `--lib-page-alignment`, `--alignment-preserved` | Always 16 KB (the default of `apksigner`) |
| Selection of the signature schemes | `--v1-signing-enabled` to `--v4-signing-enabled` | No, all are created |
| Supported Android versions | `--min-sdk-version`, `--max-sdk-version` | No, the minimum is always read from the `AndroidManifest.xml` |
| Different certificates for several ranges of Android versions | `--signer-for-min-sdk-version` | No, only one change from the oldest to the current certificate |
| Multiple independent signers | `--next-signer` without lineage | No |
| Adding a signature to existing ones | `--append-signature` | No, existing signatures are always replaced |
| Rejecting debuggable apps | `--debuggable-apk-permitted false` | No, they are signed (the default of `apksigner`) |
| Rotation for preview versions of Android | `--rotation-targets-dev-release` | No |
| Hybrid signatures | `--hybrid-signer-role`, `--hybrid-min-sdk-version` | No |
| Source stamps | `--stamp-signer` | No |
| fs-verity digests in v2 and v3 | `--verity-enabled` | No |
| File size as multiple of 4 KB | `--align-file-size` | No |
| Deterministic DSA signatures | `--deterministic-dsa-signing` | No |
| List of files to keep in memory (`pinlist.meta`) | automatic | No, an existing list is removed as it would be wrong after signing |

### Other Commands

| Command | Signing Server |
|---|---|
| `verify` | No. It is only detected whether a file has a signature. Every created signature is checked against the certificate |
| `rotate` | Only as part of signing. The created lineage can't be exported |
| `lineage` | No. To change what a previous certificate is still trusted for, provide a file created by `apksigner` as `LineageFile` |

### Intended Differences

* APKs with 65535 or more files or a size of about 4 GB are rejected. `apksigner` signs them, but Android can't verify their v2 and newer signatures.
* Native libraries are aligned to 16 KB even if the APK requests a smaller alignment for them.
* Archives with overlapping entries are rejected.

### Keeping this up to date

The official source code is developed on the branch `mirror-goog-studio-main` of [apksig](https://android.googlesource.com/platform/tools/apksig), other branches like `main` are outdated.
The implementation was last compared with the commit [f7eea12](https://android.googlesource.com/platform/tools/apksig/+/f7eea12c33f469a894ee3ec218e233954e347cfb) of December 2026. Most changes there affect the verification or special signing modes, so a review is only needed for new Android versions or signature schemes. The changes since then can be listed with:

```
git clone --branch mirror-goog-studio-main https://android.googlesource.com/platform/tools/apksig
git -C apksig log --no-merges --oneline f7eea12.. -- src/main
```

The tests in `SigningServer.Android.Tests` compare the signatures with the installed version of `apksigner`.
