using System.Collections.Generic;
using System.Security.Cryptography.X509Certificates;

namespace SigningServer.Authenticode.Timestamps;

/// <summary>
/// The confirmation of a timestamp server in the form in which it is stored in a signature.
/// </summary>
/// <param name="AttributeType">The object identifier of the unsigned attribute.</param>
/// <param name="AttributeValue">The encoded value of the attribute.</param>
/// <param name="Certificates">The certificates which have to be added to the signature.</param>
public sealed record Timestamp(
    string AttributeType,
    byte[] AttributeValue,
    IReadOnlyCollection<X509Certificate2> Certificates);
