using System;
using Microsoft.Extensions.Logging;
using SigningServer.Android;
using SigningServer.Authenticode;
using SigningServer.ClickOnce;
using SigningServer.Core;
using SigningServer.MsSign;
using SigningServer.NuGet;

namespace SigningServer.Signing;

public class DefaultSigningToolProvider : EnumerableSigningToolProvider
{
    public DefaultSigningToolProvider(ILoggerFactory loggerFactory)
        : base(new ISigningTool[]
            {
                new AuthenticodeSigningTool(loggerFactory.CreateLogger<AuthenticodeSigningTool>()),
                new AndroidApkSigningTool(), 
                new JarSigningTool(),
                new EncryptedAppPackageSigningTool(loggerFactory.CreateLogger<EncryptedAppPackageSigningTool>()),
                new ClickOnceSigningTool(loggerFactory.CreateLogger<ClickOnceSigningTool>()),
                new NuGetSigningTool(loggerFactory.CreateLogger<NuGetSigningTool>())
            })
    {
    }
}
