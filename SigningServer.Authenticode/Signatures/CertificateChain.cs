using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;

namespace SigningServer.Authenticode.Signatures;

internal static class CertificateChain
{
    /// <summary>
    /// Gets the issuers of the certificate up to and including the root, as far as they are known to the system or can be downloaded.
    /// Problems which prevent Windows from trusting signatures of the certificate are logged as warnings.
    /// </summary>
    public static IReadOnlyCollection<X509Certificate2> GetIssuers(X509Certificate2 certificate, ILogger logger)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllFlags;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(10);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ObjectIdentifiers.CodeSigning));
        chain.Build(certificate);

        var problems = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (all, status) => all | status.Status);
        if (problems.HasFlag(X509ChainStatusFlags.PartialChain))
        {
            logger.LogWarning("Not all issuers of the certificate '{Subject}' were found, signatures might not be trusted", certificate.Subject);
        }

        if (problems.HasFlag(X509ChainStatusFlags.NotValidForUsage))
        {
            logger.LogWarning("The certificate '{Subject}' is not issued for code signing, signatures will not be trusted", certificate.Subject);
        }

        return chain.ChainElements
            .Skip(1)
            .Select(element => X509CertificateLoader.LoadCertificate(element.Certificate.RawData))
            .ToArray();
    }
}
