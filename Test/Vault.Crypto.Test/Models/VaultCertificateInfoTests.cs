// <copyright file="VaultCertificateInfoTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>
using Vault.Crypto.Dtos;
using Xunit;

namespace Vault.Crypto.Test.Models;

/// <summary>
/// Unit tests for <see cref="VaultCertificateInfo"/> data class.
/// </summary>
public class VaultCertificateInfoTests
{
    /// <summary>
    /// Tests that all properties can be set and retrieved correctly.
    /// </summary>
    [Fact]
    public void Properties_SetAndGet_AllValuesCorrect()
    {
        // Arrange
        var guid = Guid.NewGuid();
        var info = new VaultCertificateInfo
        {
            Thumbprint = "THUMB123",
            VaultName = "VaultName",
            Subject = "CN=Vault: VaultName, O=Org, OU=Unit",
            KeySizeInBits = 2048,
            NotBefore = new DateTime(2020, 1, 1),
            NotAfter = new DateTime(2030, 1, 1),
            HasPrivateKey = true,
            IsValid = true,
            HasVaultOid = true,
            IsExportable = false,
            CertificateBindingId = guid,
        };

        // Assert
        Assert.Equal("THUMB123", info.Thumbprint);
        Assert.Equal("VaultName", info.VaultName);
        Assert.Equal("CN=Vault: VaultName, O=Org, OU=Unit", info.Subject);
        Assert.Equal(2048, info.KeySizeInBits);
        Assert.Equal(new DateTime(2020, 1, 1), info.NotBefore);
        Assert.Equal(new DateTime(2030, 1, 1), info.NotAfter);
        Assert.True(info.HasPrivateKey);
        Assert.True(info.IsValid);
        Assert.True(info.HasVaultOid);
        Assert.False(info.IsExportable);
        Assert.Equal(guid, info.CertificateBindingId);
    }

    /// <summary>
    /// Tests that nullable properties can be set to null and retrieved as null.
    /// </summary>
    [Fact]
    public void NullableProperties_CanBeNull()
    {
        // Arrange
        var info = new VaultCertificateInfo
        {
            Thumbprint = "T",
            VaultName = "V",
            Subject = "S",
            KeySizeInBits = 2048,
            NotBefore = DateTime.UtcNow,
            NotAfter = DateTime.UtcNow.AddYears(1),
            HasPrivateKey = false,
            IsValid = false,
            HasVaultOid = false,
            IsExportable = null,
            CertificateBindingId = null,
        };

        // Assert
        Assert.Null(info.IsExportable);
        Assert.Null(info.CertificateBindingId);
    }

    // --- VCS-079: Property validation tests ---
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void Constructor_InvalidThumbprint_ThrowsArgumentException(string? thumbprint)
    {
        Assert.Throws<ArgumentException>(() => new VaultCertificateInfo
        {
            Thumbprint = thumbprint!,
            VaultName = "Vault",
            Subject = "CN=Vault: Vault",
            KeySizeInBits = 2048,
            NotBefore = new DateTime(2020, 1, 1),
            NotAfter = new DateTime(2030, 1, 1),
            HasPrivateKey = true,
            IsValid = true,
            HasVaultOid = true,
        });
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void Constructor_InvalidVaultName_ThrowsArgumentException(string? vaultName)
    {
        Assert.Throws<ArgumentException>(() => new VaultCertificateInfo
        {
            Thumbprint = "THUMB123",
            VaultName = vaultName!,
            Subject = "CN=Vault: Vault",
            KeySizeInBits = 2048,
            NotBefore = new DateTime(2020, 1, 1),
            NotAfter = new DateTime(2030, 1, 1),
            HasPrivateKey = true,
            IsValid = true,
            HasVaultOid = true,
        });
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void Constructor_InvalidSubject_ThrowsArgumentException(string? subject)
    {
        Assert.Throws<ArgumentException>(() => new VaultCertificateInfo
        {
            Thumbprint = "THUMB123",
            VaultName = "Vault",
            Subject = subject!,
            KeySizeInBits = 2048,
            NotBefore = new DateTime(2020, 1, 1),
            NotAfter = new DateTime(2030, 1, 1),
            HasPrivateKey = true,
            IsValid = true,
            HasVaultOid = true,
        });
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(-100)]
    [InlineData(int.MinValue)]
    public void Constructor_NegativeKeySizeInBits_ThrowsArgumentOutOfRangeException(int keySize)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new VaultCertificateInfo
        {
            Thumbprint = "THUMB123",
            VaultName = "Vault",
            Subject = "CN=Vault: Vault",
            KeySizeInBits = keySize,
            NotBefore = new DateTime(2020, 1, 1),
            NotAfter = new DateTime(2030, 1, 1),
            HasPrivateKey = true,
            IsValid = true,
            HasVaultOid = true,
        });
    }

    [Fact]
    public void Constructor_ZeroKeySizeInBits_Succeeds()
    {
        // KeySizeInBits = 0 is valid when the certificate has no RSA key
        var info = new VaultCertificateInfo
        {
            Thumbprint = "THUMB123",
            VaultName = "Vault",
            Subject = "CN=Vault: Vault",
            KeySizeInBits = 0,
            NotBefore = new DateTime(2020, 1, 1),
            NotAfter = new DateTime(2030, 1, 1),
            HasPrivateKey = false,
            IsValid = true,
            HasVaultOid = true,
        };

        Assert.Equal(0, info.KeySizeInBits);
    }

    [Fact]
    public void Constructor_EmptyGuidCertificateBindingId_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => new VaultCertificateInfo
        {
            Thumbprint = "THUMB123",
            VaultName = "Vault",
            Subject = "CN=Vault: Vault",
            KeySizeInBits = 2048,
            NotBefore = new DateTime(2020, 1, 1),
            NotAfter = new DateTime(2030, 1, 1),
            HasPrivateKey = true,
            IsValid = true,
            HasVaultOid = true,
            CertificateBindingId = Guid.Empty,
        });
    }

    [Fact]
    public void Constructor_NullCertificateBindingId_Succeeds()
    {
        // Null is valid for legacy certificates without binding extension
        var info = new VaultCertificateInfo
        {
            Thumbprint = "THUMB123",
            VaultName = "Vault",
            Subject = "CN=Vault: Vault",
            KeySizeInBits = 2048,
            NotBefore = new DateTime(2020, 1, 1),
            NotAfter = new DateTime(2030, 1, 1),
            HasPrivateKey = true,
            IsValid = true,
            HasVaultOid = true,
            CertificateBindingId = null,
        };

        Assert.Null(info.CertificateBindingId);
    }

    [Fact]
    public void Constructor_NotBeforeAfterNotAfter_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => new VaultCertificateInfo
        {
            Thumbprint = "THUMB123",
            VaultName = "Vault",
            Subject = "CN=Vault: Vault",
            KeySizeInBits = 2048,
            NotBefore = new DateTime(2030, 1, 1),
            NotAfter = new DateTime(2020, 1, 1),
            HasPrivateKey = true,
            IsValid = true,
            HasVaultOid = true,
        });
    }

    [Fact]
    public void Constructor_NotBeforeEqualsNotAfter_ThrowsArgumentException()
    {
        var date = new DateTime(2025, 6, 1);
        Assert.Throws<ArgumentException>(() => new VaultCertificateInfo
        {
            Thumbprint = "THUMB123",
            VaultName = "Vault",
            Subject = "CN=Vault: Vault",
            KeySizeInBits = 2048,
            NotBefore = date,
            NotAfter = date,
            HasPrivateKey = true,
            IsValid = true,
            HasVaultOid = true,
        });
    }
}
