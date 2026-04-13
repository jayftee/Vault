// <copyright file="VaultCryptoExceptionTestFixture.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Vault.Crypto.Dtos;
using Vault.Crypto.Services;

namespace Vault.Crypto.Test.Models;

/// <summary>
/// Shared test fixture for VaultCryptoException tests.
/// Creates valid and expired certificates for testing error scenarios.
/// </summary>
public class VaultCryptoExceptionTestFixture : IDisposable
{
    private readonly CertificateManager _certManager = new(
        global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid,
        global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName);

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultCryptoExceptionTestFixture"/> class.
    /// </summary>
    public VaultCryptoExceptionTestFixture()
    {
        // Create valid certificate
        var validOptions = new VaultCertificateOptions
        {
            VaultName = "ErrorTestValid",
            ValidityPeriodDays = 30,
            CertificateBindingId = Guid.NewGuid(),
        };
        var validResult = _certManager.CreateVaultCertificate(validOptions);
        _certManager.InstallCertificate(validResult.Certificate);
        ValidCertThumbprint = validResult.Certificate.Thumbprint;

        // Create expired certificate (validity ended yesterday)
        using var expiredRsa = RSA.Create(2048);
        var expiredRequest = new CertificateRequest(
            "CN=Vault: ErrorTestExpired",
            expiredRsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        expiredRequest.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
                critical: true));

        var expiredCert = expiredRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-10), // Started 10 days ago
            DateTimeOffset.UtcNow.AddDays(-1)); // Expired yesterday

        var pfxData = expiredCert.Export(X509ContentType.Pfx, string.Empty);
#pragma warning disable SYSLIB0057
        var expiredWithKey = new X509Certificate2(
            pfxData,
            string.Empty,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.MachineKeySet);
#pragma warning restore SYSLIB0057
        expiredCert.Dispose();

        _certManager.InstallCertificate(expiredWithKey);
        ExpiredCertThumbprint = expiredWithKey.Thumbprint;
        expiredWithKey.Dispose();
    }

    /// <summary>
    /// Gets the thumbprint of the valid test certificate.
    /// </summary>
    public string ValidCertThumbprint { get; }

    /// <summary>
    /// Gets the thumbprint of the expired test certificate.
    /// </summary>
    public string ExpiredCertThumbprint { get; }

    /// <inheritdoc/>
    public void Dispose()
    {
        try
        {
            _certManager.RemoveCertificate(ValidCertThumbprint);
        }
        catch
        {
            // Ignore cleanup errors
        }

        try
        {
            _certManager.RemoveCertificate(ExpiredCertThumbprint);
        }
        catch
        {
            // Ignore cleanup errors
        }

        GC.SuppressFinalize(this);
    }
}
