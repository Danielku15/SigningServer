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
    * Not supported are hybrid signatures with post-quantum keys (v3.2, v4.2), source stamps and lists of pinned files. The data of the latter two is removed when signing, as it would be wrong.
* `.aab`
    * For simplicity reasons they will be treated exactly like `.jar` files. 
* `.jar`
    * `SHA-1`, `SHA-256`, `SHA-384` and `SHA-512` can be selected for the digests and the signature. If no or an unknown algorithm is provided `SHA-256` will be used.
    * RSA, ECDSA and DSA certificates are supported.
    * The intermediate certificates are embedded, so that Java can validate the certificate. They have to be available in the certificate store of the system or for download. The root certificate is not embedded.
    * The signature is timestamped if a timestamp server is configured. Otherwise the signature might not be trusted anymore once the certificate expires. If no timestamp can be obtained, the signing fails.
    * All existing signatures are replaced when a signed file is signed again.
    * If `.apk` files are renamed to `.jar` they will be treated like JARs and no auto detection for APK signing will happen.
