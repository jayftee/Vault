// <copyright file="FakeCertificateManager.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Vault.Crypto.Dtos;
using Vault.Crypto.Interfaces;
using Vault.Crypto.Models;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Test double for <see cref="ICertificateManager"/> that creates a minimal in-memory certificate.
/// </summary>
internal sealed class FakeCertificateManager : ICertificateManager
{
    /// <summary>
    /// Gets the number of times <see cref="InstallCertificate"/> was called, for verification in tests.
    /// </summary>
    public int InstallCallCount { get; private set; }

    /// <summary>
    /// Gets or sets an optional callback invoked when <see cref="InstallCertificate"/> is called.
    /// </summary>
    public Action? OnInstall { get; set; }

    /// <summary>
    /// Gets or sets an optional callback invoked when <see cref="RemoveCertificate"/> is called.
    /// </summary>
    public Action<string>? OnRemove { get; set; }

    public int ListCallCount { get; private set; }

    public StoreName LastListStoreName { get; private set; } = StoreName.My;

    public int LastListMaxResults { get; private set; } = 1000;

    public List<VaultCertificateInfo> ListedCertificates { get; set; } = [];

    /// <summary>Gets the number of times <see cref="ExportCertificateToPfx"/> was called.</summary>
    public int ExportCallCount { get; private set; }

    /// <summary>Gets the thumbprint passed in the last <see cref="ExportCertificateToPfx"/> call.</summary>
    public string? LastExportThumbprint { get; private set; }

    /// <summary>Gets the output path passed in the last <see cref="ExportCertificateToPfx"/> call.</summary>
    public string? LastExportPath { get; private set; }

    public VaultCertificateResult CreateVaultCertificate(VaultCertificateOptions options)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={options.VaultName}",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-1);
        var notAfter = notBefore.AddYears(1);
        var cert = request.CreateSelfSigned(notBefore, notAfter);

        return new VaultCertificateResult
        {
            Certificate = cert,
            Thumbprint = cert.Thumbprint,
            VaultName = options.VaultName,
            KeySizeInBits = 2048,
            NotBefore = notBefore,
            NotAfter = notAfter,
            CertificateBindingId = options.CertificateBindingId,
        };
    }

    public void InstallCertificate(X509Certificate2 certificate, StoreName storeName = StoreName.My, bool validateAsVaultCertificate = false)
    {
        InstallCallCount++;
        OnInstall?.Invoke();
    }

    public void ExportCertificateToPfx(string thumbprint, string outputPath, string password)
    {
        ExportCallCount++;
        LastExportThumbprint = thumbprint;
        LastExportPath = outputPath;
    }

    public string ImportCertificateFromPfx(string pfxPath, string password, StoreName storeName = StoreName.My, bool markKeyAsExportable = false)
    {
        throw new NotSupportedException("Not needed in Command tests.");
    }

    public void ValidateVaultCertificate(string thumbprint)
    {
        // no-op in tests
    }

    public void RemoveCertificate(string thumbprint, StoreName storeName = StoreName.My)
    {
        OnRemove?.Invoke(thumbprint);
    }

    public void GrantPrivateKeyAccess(string thumbprint, string identityReference)
    {
        // no-op in tests
    }

    public List<VaultCertificateInfo> ListVaultCertificates(StoreName storeName = StoreName.My, int maxResults = 1000)
    {
        ListCallCount++;
        LastListStoreName = storeName;
        LastListMaxResults = maxResults;
        return [..ListedCertificates];
    }

    public string? GetVaultNameFromCertificate(string thumbprint)
    {
        return null;
    }

    public bool IsVaultCertificate(string thumbprint)
    {
        return false;
    }
}
