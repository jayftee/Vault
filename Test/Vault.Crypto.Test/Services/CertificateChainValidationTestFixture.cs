// <copyright file="CertificateChainValidationTestFixture.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Crypto.Dtos;
using Vault.Crypto.Services;

namespace Vault.Crypto.Test.Services;

/// <summary>
/// Shared test fixture for certificate chain validation tests.
/// Creates a valid self-signed certificate for testing.
/// </summary>
public class CertificateChainValidationTestFixture : IDisposable
{
    private readonly CertificateManager _certManager = new(
        global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid,
        global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName);

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateChainValidationTestFixture"/> class.
    /// </summary>
    public CertificateChainValidationTestFixture()
    {
        ValidCertBindingId = Guid.NewGuid();
        var options = new VaultCertificateOptions
        {
            VaultName = "ChainValidationTest",
            CertificateBindingId = ValidCertBindingId,
            ValidityPeriodDays = 30,
        };

        var result = _certManager.CreateVaultCertificate(options);
        _certManager.InstallCertificate(result.Certificate);
        ValidCertThumbprint = result.Certificate.Thumbprint;
    }

    /// <summary>
    /// Gets the thumbprint of the valid test certificate.
    /// </summary>
    public string ValidCertThumbprint { get; }

    /// <summary>
    /// Gets the certificate binding ID for the valid test certificate.
    /// </summary>
    public Guid ValidCertBindingId { get; }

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

        GC.SuppressFinalize(this);
    }
}
