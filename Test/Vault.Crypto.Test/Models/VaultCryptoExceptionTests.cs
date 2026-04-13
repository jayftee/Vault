// <copyright file="VaultCryptoExceptionTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Diagnostics;

using Vault.Crypto.Exceptions;
using Vault.Crypto.Models;
using Vault.Crypto.Services;
using Xunit;

namespace Vault.Crypto.Test.Models;

/// <summary>
/// Tests for VaultCryptoException to verify it prevents information leakage (Issue #5).
/// These tests ensure error messages don't reveal implementation details that could aid attackers.
/// </summary>
public class VaultCryptoExceptionTests : IClassFixture<VaultCryptoExceptionTestFixture>
{
    private readonly string _validCertThumbprint;
    private readonly string _invalidThumbprint = "0000000000000000000000000000000000000000";
    private readonly string _expiredCertThumbprint;

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultCryptoExceptionTests"/> class.
    /// </summary>
    /// <param name="fixture">Test fixture providing shared certificates.</param>
    public VaultCryptoExceptionTests(VaultCryptoExceptionTestFixture fixture)
    {
        _validCertThumbprint = fixture.ValidCertThumbprint;
        _expiredCertThumbprint = fixture.ExpiredCertThumbprint;
    }

    /// <summary>
    /// Tests that all error scenarios produce the same generic error message.
    /// This prevents attackers from distinguishing between different failure modes.
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task AllErrors_ProduceIdenticalMessage()
    {
        var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid);
        var messages = new List<string>();

        // Error 1: Invalid thumbprint (certificate not found)
        try
        {
            await svc.EncryptAsync(new byte[] { 1, 2, 3 }, _invalidThumbprint, Guid.NewGuid());
        }
        catch (VaultCryptoException ex)
        {
            messages.Add(ex.Message);
        }

        // Error 2: Plaintext too large
        try
        {
            var largePlaintext = new byte[2_000_000];
            await svc.EncryptAsync(largePlaintext, _validCertThumbprint, Guid.NewGuid());
        }
        catch (VaultCryptoException ex)
        {
            messages.Add(ex.Message);
        }

        // Error 3: Ciphertext too large
        try
        {
            var largeCiphertext = new byte[2_000_000];
            await svc.DecryptAsync(_validCertThumbprint, Guid.NewGuid(), new byte[256], new byte[12], largeCiphertext);
        }
        catch (VaultCryptoException ex)
        {
            messages.Add(ex.Message);
        }

        // Error 4: Expired certificate
        try
        {
            await svc.EncryptAsync(new byte[] { 1, 2, 3 }, _expiredCertThumbprint, Guid.NewGuid());
        }
        catch (VaultCryptoException ex)
        {
            messages.Add(ex.Message);
        }

        // Assert: All messages should be identical
        Assert.True(messages.Count >= 3);
        var firstMessage = messages[0];
        Assert.All(messages, msg => Assert.Equal(firstMessage, msg));
        Assert.Contains("Cryptographic operation failed", firstMessage);
     }

    /// <summary>
    /// Tests that error messages don't leak sensitive information like thumbprints.
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task ErrorMessage_DoesNotContainThumbprint()
    {
        var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid);

        try
        {
            await svc.EncryptAsync(new byte[] { 1, 2, 3 }, _invalidThumbprint, Guid.NewGuid());
            Assert.Fail("Should have thrown VaultCryptoException");
        }
        catch (VaultCryptoException ex)
        {
            // Verify thumbprint is not in the message
            Assert.DoesNotContain(_invalidThumbprint, ex.Message);
            Assert.DoesNotContain("0000", ex.Message);
        }
    }

    /// <summary>
    /// Tests that error messages don't leak parameter names.
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task ErrorMessage_DoesNotContainParameterNames()
    {
        var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid);
        var messages = new List<string>();

        // Test various error scenarios and collect messages
        try
        {
            var largePlaintext = new byte[2_000_000];
            await svc.EncryptAsync(largePlaintext, _validCertThumbprint, Guid.NewGuid());
        }
        catch (VaultCryptoException ex)
        {
            messages.Add(ex.Message);
        }

        try
        {
            var largeCiphertext = new byte[2_000_000];
            await svc.DecryptAsync(_validCertThumbprint, Guid.NewGuid(), new byte[256], new byte[12], largeCiphertext);
        }
        catch (VaultCryptoException ex)
        {
            messages.Add(ex.Message);
        }

        // Verify no parameter names leaked
        foreach (var message in messages)
        {
            Assert.DoesNotContain("plaintext", message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("ciphertext", message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("encryptedDek", message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("nonce", message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("thumbprint", message, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>
    /// Tests that error messages don't leak implementation details like sizes or key info.
    /// <returns>A task representing the asynchronous test operation.</returns>
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task ErrorMessage_DoesNotContainImplementationDetails()
    {
        var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid);

        // Test plaintext size validation
        try
        {
            var largePlaintext = new byte[2_000_000];
            await svc.EncryptAsync(largePlaintext, _validCertThumbprint, Guid.NewGuid());
        }
        catch (VaultCryptoException ex)
        {
            // Should not reveal size limits
            Assert.DoesNotContain("1048576", ex.Message); // 1MB limit
            Assert.DoesNotContain("bytes", ex.Message);
            Assert.DoesNotContain("size", ex.Message, StringComparison.OrdinalIgnoreCase);

            // Should not reveal RSA details
            Assert.DoesNotContain("RSA", ex.Message);
            Assert.DoesNotContain("2048", ex.Message);
            Assert.DoesNotContain("bits", ex.Message);
        }
    }

    /// <summary>
    /// Tests that all errors include a correlation ID for internal log correlation.
    /// <returns>A task representing the asynchronous test operation.</returns>
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task AllErrors_IncludeCorrelationId()
    {
        var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid);
        var correlationIds = new List<string>();

        // Collect correlation IDs from different error scenarios
        try
        {
            await svc.EncryptAsync(new byte[] { 1 }, _invalidThumbprint, Guid.NewGuid());
        }
        catch (VaultCryptoException ex)
        {
            correlationIds.Add(ex.CorrelationId);
        }

        try
        {
            var large = new byte[2_000_000];
            await svc.EncryptAsync(large, _validCertThumbprint, Guid.NewGuid());
        }
        catch (VaultCryptoException ex)
        {
            correlationIds.Add(ex.CorrelationId);
        }

        // Verify all have correlation IDs and they're unique
        Assert.All(correlationIds, id =>
        {
            Assert.NotNull(id);
            Assert.NotEmpty(id);
            Assert.True(Guid.TryParse(id, out _), "Correlation ID should be a valid GUID");
        });

        // Verify correlation IDs are unique (not reused)
        Assert.Equal(correlationIds.Count, correlationIds.Distinct().Count());
    }

    /// <summary>
    /// Tests that correlation ID is accessible via exception Data property.
    /// <returns>A task representing the asynchronous test operation.</returns>
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task CorrelationId_AvailableInExceptionData()
    {
        var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid);

        try
        {
            await svc.EncryptAsync(new byte[] { 1 }, _invalidThumbprint, Guid.NewGuid());
        }
        catch (VaultCryptoException ex)
        {
            Assert.NotNull(ex.Data["CorrelationId"]);
            Assert.Equal(ex.CorrelationId, ex.Data["CorrelationId"]);
        }
    }

    /// <summary>
    /// Tests that error timing is consistent across different failure modes.
    /// This helps prevent timing-based enumeration attacks.
    /// <returns>A task representing the asynchronous test operation.</returns>
    /// Note: This is a basic smoke test - production systems should have more sophisticated timing analysis.
    /// </summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Fact]
    public async Task ErrorTiming_IsConsistentAcrossFailureModes()
    {
        var svc = new CryptoService(TestCertificateManagerConstants.CertificateOid);
        var timings = new List<long>();

        // Measure timing for certificate not found error
        for (int i = 0; i < 5; i++)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                await svc.EncryptAsync(new byte[] { 1, 2, 3 }, _invalidThumbprint, Guid.NewGuid());
            }
            catch (VaultCryptoException)
            {
                // Expected
            }

            sw.Stop();
            timings.Add(sw.ElapsedMilliseconds);
        }

        // Measure timing for expired certificate error
        var expiredTimings = new List<long>();
        for (int i = 0; i < 5; i++)
        {
            var sw = Stopwatch.StartNew();
            try
            {
                await svc.EncryptAsync(new byte[] { 1, 2, 3 }, _expiredCertThumbprint, Guid.NewGuid());
            }
            catch (VaultCryptoException)
            {
                // Expected
            }

            sw.Stop();
            expiredTimings.Add(sw.ElapsedMilliseconds);
        }

        // Verify timings are in the same ballpark (within 10x factor)
        // This is a very loose check - timing attacks are sophisticated
        var avgNotFound = timings.Average();
        var avgExpired = expiredTimings.Average();
        var ratio = Math.Max(avgNotFound, avgExpired) / Math.Max(Math.Min(avgNotFound, avgExpired), 1);

        // Allow up to 10x difference (certificate store lookup can vary)
        Assert.True(ratio < 10, $"Timing difference too large: {avgNotFound}ms vs {avgExpired}ms (ratio: {ratio})");
    }
}
