namespace SigningServer.Authenticode.Signatures;

internal static class ObjectIdentifiers
{
    // PKCS #7 and PKCS #9
    public const string Data = "1.2.840.113549.1.7.1";
    public const string SignedData = "1.2.840.113549.1.7.2";
    public const string ContentType = "1.2.840.113549.1.9.3";
    public const string MessageDigest = "1.2.840.113549.1.9.4";
    public const string CounterSignature = "1.2.840.113549.1.9.6";

    // Public keys
    public const string RsaEncryption = "1.2.840.113549.1.1.1";
    public const string EcPublicKey = "1.2.840.10045.2.1";

    // Authenticode
    public const string SpcIndirectData = "1.3.6.1.4.1.311.2.1.4";
    public const string SpcPeImageData = "1.3.6.1.4.1.311.2.1.15";
    public const string SpcLink = "1.3.6.1.4.1.311.2.1.28";
    public const string SpcSipInfo = "1.3.6.1.4.1.311.2.1.30";
    public const string EnhancedHash = "1.3.6.1.4.1.311.2.5.1";
    public const string AuthenticodeTimestampRequest = "1.3.6.1.4.1.311.3.2.1";
    public const string Rfc3161CounterSignature = "1.3.6.1.4.1.311.3.3.1";

    // Catalogs
    public const string CertificateTrustList = "1.3.6.1.4.1.311.10.1";
    public const string CatalogList = "1.3.6.1.4.1.311.12.1.1";
    public const string CatalogListMember2 = "1.3.6.1.4.1.311.12.1.3";
    public const string CatalogNameValue = "1.3.6.1.4.1.311.12.2.1";
    public const string CatalogMemberInfo2 = "1.3.6.1.4.1.311.12.2.3";

    // Extended key usages
    public const string CodeSigning = "1.3.6.1.5.5.7.3.3";
    public const string TimeStamping = "1.3.6.1.5.5.7.3.8";
}
