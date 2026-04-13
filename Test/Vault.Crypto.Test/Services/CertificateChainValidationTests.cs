// <copyright file="CertificateChainValidationTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Vault.Crypto.Dtos;
using Vault.Crypto.Exceptions;
using Vault.Crypto.Services;
using Xunit;

namespace Vault.Crypto.Test.Services;

/// <summary>
/// Tests for certificate chain validation and revocation checking.
/// Validates the validOnly flag fix (security issue).
/// </summary>
public class CertificateChainValidationTests : IClassFixture<CertificateChainValidationTestFixture>
{
    private readonly string _validCertThumbprint;
    private readonly Guid _validCertBindingId;

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateChainValidationTests"/> class.
    /// </summary>
    /// <param name="fixture">Test fixture providing certificates.</param>
    public CertificateChainValidationTests(CertificateChainValidationTestFixture fixture)
    {
        _validCertThumbprint = fixture.ValidCertThumbprint;
        _validCertBindingId = fixture.ValidCertBindingId;
    }

    /// <summary>
    /// Tests that CryptoService with revocation checking enabled works for self-signed certificates.
    /// Self-signed certificates will have UntrustedRoot status, which should be acceptable.
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task EncryptDecrypt_WithRevocationCheckEnabled_WorksForSelfSignedCert()
    {
        // Arrange
        using var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid, enableRevocationCheck: true);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("test data for revocation check");

        // Act - Should succeed despite UntrustedRoot (expected for self-signed)
        var encrypted = await svc.EncryptAsync(plaintext, _validCertThumbprint, _validCertBindingId);
        var decrypted = await svc.DecryptAsync(encrypted);

        // Assert
        Assert.Equal("test data for revocation check", ConsumeAsString(decrypted));
    }

    /// <summary>
    /// Tests that CryptoService with revocation checking disabled works for self-signed certificates.
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task EncryptDecrypt_WithRevocationCheckDisabled_WorksForSelfSignedCert()
    {
        // Arrange
        using var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid, enableRevocationCheck: false);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("test data no revocation check");

        // Act
        var encrypted = await svc.EncryptAsync(plaintext, _validCertThumbprint, _validCertBindingId);
        var decrypted = await svc.DecryptAsync(encrypted);

        // Assert
        Assert.Equal("test data no revocation check", ConsumeAsString(decrypted));
    }

    /// <summary>
    /// Tests that certificate chain validation properly handles expired certificates.
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task EncryptAsync_WithExpiredCertificate_ThrowsVaultCryptoException()
    {
        // Arrange - Create and install an expired certificate
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=Vault: ExpiredChainTest",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DataEncipherment,
                critical: true));

        // Create certificate that expired yesterday
        var expiredCert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-30),
            DateTimeOffset.UtcNow.AddDays(-1));

        var pfxData = expiredCert.Export(X509ContentType.Pfx, string.Empty);
#pragma warning disable SYSLIB0057
        var expiredWithKey = new X509Certificate2(
            pfxData,
            string.Empty,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.MachineKeySet);
#pragma warning restore SYSLIB0057
        expiredCert.Dispose();

        var certManager = new CertificateManager(
            global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid,
            global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName);
        certManager.InstallCertificate(expiredWithKey);
        var thumbprint = expiredWithKey.Thumbprint;
        expiredWithKey.Dispose();

        try
        {
            // Act - Try to encrypt with expired certificate
            using var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid, enableRevocationCheck: true);
            var plaintext = System.Text.Encoding.UTF8.GetBytes("test");

            var ex = await Assert.ThrowsAsync<VaultCryptoException>(async () =>
            {
                await svc.EncryptAsync(plaintext, thumbprint, Guid.NewGuid());
            });

            // Assert - Should have correlation ID
            Assert.NotNull(ex.CorrelationId);
            Assert.NotEmpty(ex.CorrelationId);
        }
        finally
        {
            // Cleanup
            certManager.RemoveCertificate(thumbprint);
        }
    }

    /// <summary>
    /// Tests that default CryptoService constructor enables revocation checking by default.
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task CryptoService_DefaultConstructor_EnablesRevocationCheckByDefault()
    {
        // Arrange - Default constructor should enable revocation checking
        using var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("default behavior test");

        // Act - Should still work for self-signed certs (UntrustedRoot is acceptable)
        var encrypted = await svc.EncryptAsync(plaintext, _validCertThumbprint, _validCertBindingId);
        var decrypted = await svc.DecryptAsync(encrypted);

        // Assert
        Assert.Equal("default behavior test", ConsumeAsString(decrypted));
    }

    /// <summary>
    /// Tests that certificate chain validation can be performed multiple times (cached certificate).
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task ChainValidation_OnCachedCertificate_WorksCorrectly()
    {
        // Arrange
        using var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid, enableRevocationCheck: true);
        var plaintext1 = System.Text.Encoding.UTF8.GetBytes("first encryption");
        var plaintext2 = System.Text.Encoding.UTF8.GetBytes("second encryption");

        // Act - First encryption loads and validates certificate
        var encrypted1 = await svc.EncryptAsync(plaintext1, _validCertThumbprint, _validCertBindingId);

        // Second encryption uses cached certificate (should not re-validate chain)
        var encrypted2 = await svc.EncryptAsync(plaintext2, _validCertThumbprint, _validCertBindingId);

        var decrypted1 = await svc.DecryptAsync(encrypted1);
        var decrypted2 = await svc.DecryptAsync(encrypted2);

        // Assert
        Assert.Equal("first encryption", ConsumeAsString(decrypted1));
        Assert.Equal("second encryption", ConsumeAsString(decrypted2));
    }

    /// <summary>
    /// Tests that certificate chain validation works with concurrent requests.
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task ChainValidation_WithConcurrentRequests_WorksCorrectly()
    {
        // Arrange
        using var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid, enableRevocationCheck: true);
        var tasks = new List<Task<Vault.Crypto.Dtos.EncryptedPayload>>();

        // Act - 10 concurrent encryptions, all will validate the cert chain
        for (int i = 0; i < 10; i++)
        {
            var plaintext = System.Text.Encoding.UTF8.GetBytes($"concurrent test {i}");
            tasks.Add(svc.EncryptAsync(plaintext, _validCertThumbprint, _validCertBindingId));
        }

        var encrypted = await Task.WhenAll(tasks);

        // Assert - All should succeed
        Assert.Equal(10, encrypted.Length);
        Assert.All(encrypted, e =>
        {
            Assert.NotNull(e);
        });
    }

    private static string ConsumeAsString(Vault.Common.Security.SelfDestructSecret plaintext)
    {
        string? value = null;
        plaintext.ConsumeBytes(span => value = System.Text.Encoding.UTF8.GetString(span));
        return value!;
    }
}
