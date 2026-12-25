using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SigningServer.Android.Apk;

/// <summary>
/// The history of the signing certificates of an app. Every certificate is signed by its predecessor, which proves
/// to Android that updates with the new certificate are legitimate.
/// </summary>
/// <remarks>
/// Follows the Android Open Source Project (https://android.googlesource.com/platform/tools/apksig),
/// Copyright (C) 2016 The Android Open Source Project, licensed under the Apache License, Version 2.0.
/// </remarks>
internal sealed class SigningCertificateLineage
{
    private const int FileMagic = 0x3eff39d1;
    private const int Version = 1;

    // The previous certificate keeps access to installed data, shared user IDs, signature permissions and
    // authenticators, but installing an older version again is not allowed.
    private const int DefaultCapabilities = 1 | 2 | 4 | 16;

    private readonly IReadOnlyList<Node> _nodes;

    private SigningCertificateLineage(IReadOnlyList<Node> nodes) => _nodes = nodes;

    /// <summary>
    /// Creates the history for the given signers.
    /// </summary>
    /// <param name="signers">The signers from the oldest to the newest one. The private key of the newest one is not used.</param>
    public static SigningCertificateLineage Create(IReadOnlyList<ApkSignerKey> signers)
    {
        var nodes = new List<Node>(signers.Count);
        for (var i = 0; i < signers.Count; i++)
        {
            var parent = i == 0 ? null : signers[i - 1];
            var certificate = signers[i].Certificate.RawData;
            var parentAlgorithm = parent?.Algorithm.Id ?? 0;
            nodes.Add(new Node(certificate, parentAlgorithm, DefaultCapabilities,
                i == signers.Count - 1 ? 0 : signers[i].Algorithm.Id,
                parent?.Sign(EncodeSignedData(certificate, parentAlgorithm)) ?? []));
        }

        EnsureUnique(nodes);
        return new SigningCertificateLineage(nodes);
    }

    /// <summary>
    /// Reads a file created by <c>apksigner rotate</c>.
    /// </summary>
    /// <exception cref="InvalidDataException">The file is malformed or contains invalid signatures.</exception>
    public static SigningCertificateLineage ReadFile(string path)
    {
        try
        {
            var reader = new ApkBlockReader(File.ReadAllBytes(path));
            if (reader.Int32() != FileMagic || reader.Int32() != Version)
            {
                throw new InvalidDataException("Unknown format");
            }

            return Parse(reader.Prefixed());
        }
        catch (Exception e) when (e is InvalidDataException or CryptographicException)
        {
            throw new InvalidDataException($"'{path}' is not a valid signing certificate lineage: {e.Message}", e);
        }
    }

    /// <summary>
    /// Gets the part of the history from the oldest certificate up to the current one.
    /// </summary>
    /// <exception cref="InvalidOperationException">The certificates do not match the history.</exception>
    public SigningCertificateLineage Select(X509Certificate2 oldest, X509Certificate2 current)
    {
        if (!_nodes[0].Certificate.AsSpan().SequenceEqual(oldest.RawData))
        {
            throw new InvalidOperationException(
                $"The oldest certificate of the signing certificate lineage is not '{oldest.Subject}' ({oldest.Thumbprint})");
        }

        var index = _nodes.ToList().FindIndex(n => n.Certificate.AsSpan().SequenceEqual(current.RawData));
        return index > 0
            ? new SigningCertificateLineage(_nodes.Take(index + 1).ToList())
            : throw new InvalidOperationException(
                $"The signing certificate lineage has no rotation to the certificate '{current.Subject}' ({current.Thumbprint})");
    }

    /// <summary>
    /// Encodes the history in the form used within APK signatures.
    /// </summary>
    public byte[] Encode()
    {
        var writer = new ApkBlockWriter().Int32(Version);
        foreach (var node in _nodes)
        {
            writer.Prefixed(n => n
                .Prefixed(EncodeSignedData(node.Certificate, node.ParentAlgorithm))
                .Int32(node.Capabilities)
                .Int32(node.Algorithm)
                .Prefixed(node.Signature));
        }

        return writer.ToArray();
    }

    private static SigningCertificateLineage Parse(ApkBlockReader reader)
    {
        if (reader.Int32() != Version)
        {
            throw new InvalidDataException("Unknown version");
        }

        var nodes = new List<Node>();
        while (!reader.IsAtEnd)
        {
            var nodeReader = reader.Prefixed();
            var signedDataReader = nodeReader.Prefixed();
            var signedData = signedDataReader.Remaining;
            var node = new Node(signedDataReader.Prefixed().Remaining, signedDataReader.Int32(), nodeReader.Int32(),
                nodeReader.Int32(), nodeReader.Prefixed().Remaining);
            if (nodes.Count > 0)
            {
                using var parent = X509CertificateLoader.LoadCertificate(nodes[^1].Certificate);
                if (nodes[^1].Algorithm != node.ParentAlgorithm ||
                    !ApkSignatureAlgorithm.FromId(node.ParentAlgorithm).Verify(parent, signedData, node.Signature))
                {
                    throw new InvalidDataException($"Certificate {nodes.Count + 1} is not signed by its predecessor");
                }
            }

            nodes.Add(node);
        }

        if (nodes.Count == 0)
        {
            throw new InvalidDataException("No certificates found");
        }

        EnsureUnique(nodes);
        return new SigningCertificateLineage(nodes);
    }

    private static byte[] EncodeSignedData(byte[] certificate, int algorithm) =>
        new ApkBlockWriter().Prefixed(certificate).Int32(algorithm).ToArray();

    private static void EnsureUnique(List<Node> nodes)
    {
        if (nodes.Select(n => Convert.ToHexString(n.Certificate)).Distinct().Count() != nodes.Count)
        {
            throw new InvalidDataException("The same certificate is used multiple times in the signing certificate lineage");
        }
    }

    /// <param name="Certificate">The encoded certificate.</param>
    /// <param name="ParentAlgorithm">The algorithm used by the predecessor to sign this certificate.</param>
    /// <param name="Capabilities">What this certificate is still trusted for after being replaced.</param>
    /// <param name="Algorithm">The algorithm used by this certificate to sign its successor.</param>
    /// <param name="Signature">The signature of the predecessor.</param>
    private sealed record Node(byte[] Certificate, int ParentAlgorithm, int Capabilities, int Algorithm, byte[] Signature);
}
