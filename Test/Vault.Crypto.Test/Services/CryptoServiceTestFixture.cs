// <copyright file="CryptoServiceTestFixture.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Crypto.Dtos;
using Vault.Crypto.Services;

namespace Vault.Crypto.Test.Services;

/// <summary>
/// Shared fixture for CryptoService tests that creates a single test certificate.
/// This is shared across all test instances to avoid creating multiple certificates.
/// </summary>
public class CryptoServiceTestFixture : IDisposable
{
    private readonly CertificateManager _certManager;

    /// <summary>
    /// Initializes a new instance of the <see cref="CryptoServiceTestFixture"/> class.
    /// </summary>
    public CryptoServiceTestFixture()
    {
        _certManager = new CertificateManager(
            global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid,
            global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName);

        try
        {
            var result = _certManager.CreateVaultCertificate(new VaultCertificateOptions
            {
                VaultName = "TestVault-Shared",
                KeySizeInBits = 2048,
                ValidityPeriodDays = 365,
                CertificateBindingId = TestCertificateBindingId,
            });

            // Install to LocalMachine store (requires admin)
            _certManager.InstallCertificate(result.Certificate);
            TestCertThumbprint = result.Thumbprint;

            // Don't dispose result.Certificate - it needs to stay in the store
            Console.WriteLine($"[CryptoServiceTestFixture] Created and installed shared test certificate: {TestCertThumbprint}");
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"Failed to create test certificate. Administrator privileges are required. Error: {ex.Message}",
                ex);
        }
    }

    /// <summary>
    /// Gets the thumbprint of the test certificate.
    /// </summary>
    public string TestCertThumbprint { get; }

    /// <summary>
    /// Gets the binding ID of the test certificate.
    /// </summary>
    public Guid TestCertificateBindingId { get; } = new Guid("11111111-1111-1111-1111-111111111111");

    /// <summary>
    /// Disposes of the test certificate and cleans up resources.
    /// </summary>
    public void Dispose()
    {
        // Clean up the shared test certificate
        try
        {
            _certManager.RemoveCertificate(TestCertThumbprint);
            Console.WriteLine($"[CryptoServiceTestFixture] Removed shared test certificate: {TestCertThumbprint}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[CryptoServiceTestFixture] Warning: Failed to remove test certificate: {ex.Message}");
        }
    }
}
