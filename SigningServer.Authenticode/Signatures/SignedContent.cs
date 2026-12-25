namespace SigningServer.Authenticode.Signatures;

/// <summary>
/// The content of an Authenticode signature.
/// </summary>
/// <param name="ContentType">The object identifier of the content type.</param>
/// <param name="Encoded">The DER encoding of the content.</param>
public sealed record SignedContent(string ContentType, byte[] Encoded);
