using System;
using System.Linq;
using System.Security.Cryptography.X509Certificates;

namespace SigningServer.Android;

internal static class CertificateChain
{
    /// <summary>
    /// Gets the certificates between the given certificate and its root, as far as they are known to the system
    /// or can be downloaded. Neither the certificate itself nor the root is included.
    /// </summary>
    public static X509Certificate2Collection GetIntermediates(X509Certificate2 certificate)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(10);
        chain.Build(certificate);

        var intermediates = chain.ChainElements
            .Skip(1)
            .Select(e => e.Certificate)
            .Where(c => !c.SubjectName.RawData.AsSpan().SequenceEqual(c.IssuerName.RawData))
            .Select(c => X509CertificateLoader.LoadCertificate(c.RawData));
        return new X509Certificate2Collection(intermediates.ToArray());
    }
}
