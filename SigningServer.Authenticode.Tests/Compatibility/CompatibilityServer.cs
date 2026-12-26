using System;
using NUnit.Framework;
using SigningServer.Testing;

namespace SigningServer.Authenticode.Tests.Compatibility;

/// <summary>
/// The timestamp server for all tests in this namespace. Its time is fixed, so equal requests have equal answers.
/// </summary>
[SetUpFixture]
public class CompatibilityServer
{
    private static LocalTimestampServer? _server;

    internal static string Address => _server!.Address;

    [OneTimeSetUp]
    public void Start() => _server = new LocalTimestampServer(new TimestampAuthority(CompatibilityCertificate.LoadTimestamping(), new DateTimeOffset(2025, 6, 1, 12, 0, 0, TimeSpan.Zero)));

    [OneTimeTearDown]
    public void Stop() => _server?.Dispose();
}
