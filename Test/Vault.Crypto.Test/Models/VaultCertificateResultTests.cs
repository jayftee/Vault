// <copyright file="VaultCertificateResultTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Vault.Crypto.Dtos;
using Vault.Crypto.Services;
using Xunit;

namespace Vault.Crypto.Test.Tests;

/// <summary>
/// Tests for the <see cref="VaultCertificateResult"/> class to verify proper resource disposal
/// and property validation.
/// </summary>
public class VaultCertificateResultTests
{
    /// <summary>
    /// Tests that Dispose can be called without exceptions.
    /// </summary>
    [Fact]
    public void Dispose_DoesNotThrow()
    {
        // Arrange
        var manager = CreateManager();
        var result = manager.CreateVaultCertificate(new VaultCertificateOptions
        {
            VaultName = "DisposeTest",
            KeySizeInBits = 2048,
            CertificateBindingId = Guid.NewGuid(),
        });

        // Act & Assert - Should not throw
        result.Dispose();
    }

    /// <summary>
    /// Tests that multiple Dispose calls don't throw exceptions.
    /// </summary>
    [Fact]
    public void Dispose_Multiple_DoesNotThrow()
    {
        // Arrange
        var manager = CreateManager();
        var result = manager.CreateVaultCertificate(new VaultCertificateOptions
        {
            VaultName = "MultiDisposeTest",
            KeySizeInBits = 2048,
            CertificateBindingId = Guid.NewGuid(),
        });

        // Act & Assert - Multiple dispose should not throw
        result.Dispose();
        result.Dispose();
        result.Dispose();
    }

    /// <summary>
    /// Tests that using statement automatically disposes the result.
    /// </summary>
    [Fact]
    public void UsingStatement_AutomaticallyDisposes()
    {
        // Arrange
        var manager = CreateManager();
        string thumbprint;

        // Act - Using statement should dispose automatically
        using (var result = manager.CreateVaultCertificate(new VaultCertificateOptions
        {
            VaultName = "UsingTest",
            KeySizeInBits = 2048,
            CertificateBindingId = Guid.NewGuid(),
        }))
        {
            // Certificate should be usable inside using block
            Assert.NotEmpty(result.Thumbprint);
            Assert.NotNull(result.Certificate);
            thumbprint = result.Thumbprint;
        }

        // Assert - Successfully exited using block (disposal completed without exception)
        Assert.NotEmpty(thumbprint);
    }

    /// <summary>
    /// Tests that result properties are accessible before disposal.
    /// </summary>
    [Fact]
    public void Properties_BeforeDispose_AreAccessible()
    {
        // Arrange
        var manager = CreateManager();
        using var result = manager.CreateVaultCertificate(new VaultCertificateOptions
        {
            VaultName = "PropertiesTest",
            KeySizeInBits = 3072,
            ValidityPeriodDays = 730,
            CertificateBindingId = Guid.NewGuid(),
        });

        // Act & Assert - All properties should be accessible
        Assert.NotEmpty(result.Thumbprint);
        Assert.Equal("PropertiesTest", result.VaultName);
        Assert.Equal(3072, result.KeySizeInBits);
        Assert.NotNull(result.Certificate);
        Assert.NotEqual(default, result.NotBefore);
        Assert.NotEqual(default, result.NotAfter);
        Assert.True(result.NotAfter > result.NotBefore);
    }

    /// <summary>
    /// Tests that certificate properties match the result properties.
    /// </summary>
    [Fact]
    public void Certificate_PropertiesMatchResult()
    {
        // Arrange
        var manager = CreateManager();
        using var result = manager.CreateVaultCertificate(new VaultCertificateOptions
        {
            VaultName = "MatchTest",
            KeySizeInBits = 4096,
            CertificateBindingId = Guid.NewGuid(),
        });

        // Act & Assert - Result properties should match certificate
        Assert.Equal(result.Certificate.Thumbprint, result.Thumbprint);
        Assert.Equal(result.Certificate.NotBefore, result.NotBefore, TimeSpan.FromSeconds(1));
        Assert.Equal(result.Certificate.NotAfter, result.NotAfter, TimeSpan.FromSeconds(1));
    }

    // --- VCS-078: Property validation tests ---
    [Fact]
    public void Constructor_ValidProperties_Succeeds()
    {
        // Arrange & Act
        using var cert = CreateTestCertificate();
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        var notAfter = DateTimeOffset.UtcNow.AddDays(365);

        using var result = new VaultCertificateResult
        {
            Certificate = cert,
            Thumbprint = cert.Thumbprint,
            VaultName = "TestVault",
            KeySizeInBits = 2048,
            NotBefore = notBefore,
            NotAfter = notAfter,
            CertificateBindingId = Guid.NewGuid(),
        };

        // Assert
        Assert.Equal(cert, result.Certificate);
        Assert.Equal(cert.Thumbprint, result.Thumbprint);
        Assert.Equal("TestVault", result.VaultName);
        Assert.Equal(2048, result.KeySizeInBits);
        Assert.Equal(notBefore, result.NotBefore);
        Assert.Equal(notAfter, result.NotAfter);
    }

    [Fact]
    public void Constructor_NullCertificate_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => new VaultCertificateResult
        {
            Certificate = null!,
            Thumbprint = "ABCD1234ABCD1234ABCD1234ABCD1234ABCD1234",
            VaultName = "TestVault",
            KeySizeInBits = 2048,
            NotBefore = DateTimeOffset.UtcNow,
            NotAfter = DateTimeOffset.UtcNow.AddDays(365),
            CertificateBindingId = Guid.NewGuid(),
        });
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void Constructor_InvalidThumbprint_ThrowsArgumentException(string? thumbprint)
    {
        using var cert = CreateTestCertificate();

        Assert.Throws<ArgumentException>(() => new VaultCertificateResult
        {
            Certificate = cert,
            Thumbprint = thumbprint!,
            VaultName = "TestVault",
            KeySizeInBits = 2048,
            NotBefore = DateTimeOffset.UtcNow,
            NotAfter = DateTimeOffset.UtcNow.AddDays(365),
            CertificateBindingId = Guid.NewGuid(),
        });
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void Constructor_InvalidVaultName_ThrowsArgumentException(string? vaultName)
    {
        using var cert = CreateTestCertificate();

        Assert.Throws<ArgumentException>(() => new VaultCertificateResult
        {
            Certificate = cert,
            Thumbprint = cert.Thumbprint,
            VaultName = vaultName!,
            KeySizeInBits = 2048,
            NotBefore = DateTimeOffset.UtcNow,
            NotAfter = DateTimeOffset.UtcNow.AddDays(365),
            CertificateBindingId = Guid.NewGuid(),
        });
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(1024)]
    [InlineData(512)]
    [InlineData(8192)]
    public void Constructor_InvalidKeySizeInBits_ThrowsArgumentException(int keySize)
    {
        using var cert = CreateTestCertificate();

        Assert.Throws<ArgumentException>(() => new VaultCertificateResult
        {
            Certificate = cert,
            Thumbprint = cert.Thumbprint,
            VaultName = "TestVault",
            KeySizeInBits = keySize,
            NotBefore = DateTimeOffset.UtcNow,
            NotAfter = DateTimeOffset.UtcNow.AddDays(365),
            CertificateBindingId = Guid.NewGuid(),
        });
    }

    [Theory]
    [InlineData(2048)]
    [InlineData(3072)]
    [InlineData(4096)]
    public void Constructor_ValidKeySizeInBits_Succeeds(int keySize)
    {
        using var cert = CreateTestCertificate();

        using var result = new VaultCertificateResult
        {
            Certificate = cert,
            Thumbprint = cert.Thumbprint,
            VaultName = "TestVault",
            KeySizeInBits = keySize,
            NotBefore = DateTimeOffset.UtcNow,
            NotAfter = DateTimeOffset.UtcNow.AddDays(365),
            CertificateBindingId = Guid.NewGuid(),
        };

        Assert.Equal(keySize, result.KeySizeInBits);
    }

    [Fact]
    public void Constructor_EmptyGuidCertificateBindingId_ThrowsArgumentException()
    {
        using var cert = CreateTestCertificate();

        Assert.Throws<ArgumentException>(() => new VaultCertificateResult
        {
            Certificate = cert,
            Thumbprint = cert.Thumbprint,
            VaultName = "TestVault",
            KeySizeInBits = 2048,
            NotBefore = DateTimeOffset.UtcNow,
            NotAfter = DateTimeOffset.UtcNow.AddDays(365),
            CertificateBindingId = Guid.Empty,
        });
    }

    [Fact]
    public void Constructor_NotBeforeAfterNotAfter_ThrowsArgumentException()
    {
        using var cert = CreateTestCertificate();
        var now = DateTimeOffset.UtcNow;

        Assert.Throws<ArgumentException>(() => new VaultCertificateResult
        {
            Certificate = cert,
            Thumbprint = cert.Thumbprint,
            VaultName = "TestVault",
            KeySizeInBits = 2048,
            NotBefore = now.AddDays(365),
            NotAfter = now,
            CertificateBindingId = Guid.NewGuid(),
        });
    }

    [Fact]
    public void Constructor_NotBeforeEqualsNotAfter_ThrowsArgumentException()
    {
        using var cert = CreateTestCertificate();
        var now = DateTimeOffset.UtcNow;

        Assert.Throws<ArgumentException>(() => new VaultCertificateResult
        {
            Certificate = cert,
            Thumbprint = cert.Thumbprint,
            VaultName = "TestVault",
            KeySizeInBits = 2048,
            NotBefore = now,
            NotAfter = now,
            CertificateBindingId = Guid.NewGuid(),
        });
    }

    private static CertificateManager CreateManager() =>
    new CertificateManager(
        global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid,
        global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName);

    private static X509Certificate2 CreateTestCertificate(int keySizeInBits = 2048)
    {
        using var rsa = RSA.Create(keySizeInBits);
        var request = new CertificateRequest("CN=Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(365));
    }
}
