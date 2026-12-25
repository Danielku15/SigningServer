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
                new NativeSigningTool(loggerFactory.CreateLogger<NativeSigningTool>()),
                new AndroidApkSigningTool(), 
                new JarSigningTool(),
                new AppxSigningTool(loggerFactory.CreateLogger<AppxSigningTool>()),
                new ClickOnceSigningTool(loggerFactory.CreateLogger<ClickOnceSigningTool>()),
                new PowerShellSigningTool(loggerFactory.CreateLogger<PowerShellSigningTool>()),
                new NuGetSigningTool(loggerFactory.CreateLogger<NuGetSigningTool>())
            })
    {
    }
}
