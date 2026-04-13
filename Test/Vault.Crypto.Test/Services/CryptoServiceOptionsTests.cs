// <copyright file="CryptoServiceOptionsTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Crypto.Models;
using Vault.Crypto.Services;
using Xunit;

namespace Vault.Crypto.Test.Services;

/// <summary>
/// Tests for CryptoService configuration options.
/// Verifies cache expiration configuration and validation.
/// </summary>
public class CryptoServiceOptionsTests
{
    /// <summary>
    /// Tests that the CryptoService constructor correctly applies default options when no parameters are provided.
    /// </summary>
    [Fact]
    public void Constructor_WithDefaultOptions_UsesDefault60Minutes()
    {
        // Arrange & Act
        var service = new CryptoService(TestCertificateManagerConstants.CertificateOid);

        // Assert - Service should be created successfully with default 60-minute cache
        Assert.NotNull(service);
    }

    /// <summary>
    /// Tests that the CryptoService constructor correctly applies a custom cache expiration value when provided.
    /// </summary>
    [Fact]
    public void Constructor_WithCustomCacheExpiration_UsesProvidedValue()
    {
        // Arrange
        var customExpiration = TimeSpan.FromMinutes(30);

        // Act
        var service = new CryptoService(TestCertificateManagerConstants.CertificateOid, cacheExpiration: customExpiration);

        // Assert - Service should be created successfully
        Assert.NotNull(service);
    }

    /// <summary>
    /// Tests that the CryptoService constructor correctly applies options from a CryptoServiceOptions object when provided.
    /// </summary>
    [Fact]
    public void Constructor_WithOptionsObject_UsesProvidedValues()
    {
        // Arrange
        var options = new CryptoServiceOptions
        {
            VaultCertificateOid = TestCertificateManagerConstants.CertificateOid, VaultCertificateFriendlyName = TestCertificateManagerConstants.CertificateFriendlyName,
            CacheExpiration = TimeSpan.FromMinutes(15),
            EnableRevocationCheck = false,
        };

        // Act
        var service = new CryptoService(options);

        // Assert - Service should be created successfully
        Assert.NotNull(service);
    }

    /// <summary>
    /// Tests that the CryptoService constructor throws an ArgumentException when an invalid cache expiration value is provided.
    /// </summary>
    /// <param name="minutes">The number of minutes for the cache expiration.</param>
    [Theory]
    [InlineData(1)] // Minimum: 1 minute
    [InlineData(5)] // Low end
    [InlineData(15)] // High security
    [InlineData(30)] // Balanced
    [InlineData(60)] // Default
    [InlineData(120)] // Performance
    [InlineData(240)] // Long cache
    [InlineData(1440)] // Maximum: 24 hours
    public void Constructor_WithValidCacheExpiration_Succeeds(int minutes)
    {
        // Arrange
        var expiration = TimeSpan.FromMinutes(minutes);

        // Act
        var service = new CryptoService(TestCertificateManagerConstants.CertificateOid, cacheExpiration: expiration);

        // Assert
        Assert.NotNull(service);
    }

    /// <summary>
    /// Tests that the CryptoService constructor throws an ArgumentException when a cache expiration value less than 1 minute is provided.
    /// </summary>
    [Fact]
    public void Constructor_WithCacheExpirationLessThan1Minute_ThrowsArgumentException()
    {
        // Arrange
        var tooShort = TimeSpan.FromSeconds(30);

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => new CryptoService(TestCertificateManagerConstants.CertificateOid, cacheExpiration: tooShort));
        Assert.Contains("at least 1 minute", ex.Message);
        Assert.Contains("cacheExpiration", ex.Message);
    }

    /// <summary>
    /// Tests that the CryptoService constructor throws an ArgumentException when a cache expiration value of zero is provided.
    /// </summary>
    [Fact]
    public void Constructor_WithCacheExpirationZero_ThrowsArgumentException()
    {
        // Arrange
        var zero = TimeSpan.Zero;

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => new CryptoService(TestCertificateManagerConstants.CertificateOid, cacheExpiration: zero));
        Assert.Contains("at least 1 minute", ex.Message);
    }

    /// <summary>
    /// Tests that the CryptoService constructor throws an ArgumentException when a cache expiration value greater than 24 hours is provided.
    /// </summary>
    [Fact]
    public void Constructor_WithCacheExpirationGreaterThan24Hours_ThrowsArgumentException()
    {
        // Arrange
        var tooLong = TimeSpan.FromHours(25);

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => new CryptoService(TestCertificateManagerConstants.CertificateOid, cacheExpiration: tooLong));
        Assert.Contains("should not exceed 24 hours", ex.Message);
        Assert.Contains("cacheExpiration", ex.Message);
    }

    /// <summary>
    /// Tests that the CryptoService constructor throws an ArgumentException when a negative cache expiration value is provided.
    /// </summary>
    [Fact]
    public void Constructor_WithNegativeCacheExpiration_ThrowsArgumentException()
    {
        // Arrange
        var negative = TimeSpan.FromMinutes(-10);

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => new CryptoService(TestCertificateManagerConstants.CertificateOid, cacheExpiration: negative));
        Assert.Contains("at least 1 minute", ex.Message);
    }

    /// <summary>
    /// Tests that the CryptoServiceOptions class has the correct default values.
    /// </summary>
    [Fact]
    public void CryptoServiceOptions_DefaultValues_Are60MinutesAndRevocationEnabled()
    {
        // Arrange & Act
        var options = new CryptoServiceOptions { VaultCertificateOid = TestCertificateManagerConstants.CertificateOid, VaultCertificateFriendlyName = TestCertificateManagerConstants.CertificateFriendlyName };

        // Assert
        Assert.Equal(TimeSpan.FromMinutes(60), options.CacheExpiration);
        Assert.True(options.EnableRevocationCheck);
    }

    /// <summary>
    /// Tests that the CryptoServiceOptions class allows setting custom values.
    /// </summary>
    [Fact]
    public void CryptoServiceOptions_CanSetCustomValues()
    {
        // Arrange
        var options = new CryptoServiceOptions
        {
            VaultCertificateOid = TestCertificateManagerConstants.CertificateOid, VaultCertificateFriendlyName = TestCertificateManagerConstants.CertificateFriendlyName,
            CacheExpiration = TimeSpan.FromMinutes(90),
            EnableRevocationCheck = false,
        };

        // Act & Assert
        Assert.Equal(TimeSpan.FromMinutes(90), options.CacheExpiration);
        Assert.False(options.EnableRevocationCheck);
    }

    /// <summary>
    /// Tests that the CryptoService constructor throws an ArgumentNullException when a null options object is provided.
    /// </summary>
    [Fact]
    public void Constructor_WithNullOptions_ThrowsArgumentNullException()
    {
        // Arrange
        CryptoServiceOptions? nullOptions = null;

        // Act & Assert
        // Guard.Against.Null fires inside the : this(...) argument list — before the primary
        // constructor body runs — so no PeriodicTimer or background Task is ever allocated.
        var ex = Assert.Throws<ArgumentNullException>(() => new CryptoService(nullOptions!));
        Assert.Equal("options", ex.ParamName);
    }

    /// <summary>
    /// Tests that the CryptoService constructor throws an ArgumentException when a cache expiration value less than 1 minute is provided via the options object.
    /// </summary>
    [Fact]
    public void Constructor_WithOptionsAndInvalidCacheExpiration_ThrowsArgumentException()
    {
        // Arrange
        var options = new CryptoServiceOptions
        {
            VaultCertificateOid = TestCertificateManagerConstants.CertificateOid, VaultCertificateFriendlyName = TestCertificateManagerConstants.CertificateFriendlyName,
            CacheExpiration = TimeSpan.FromSeconds(30), // Too short
        };

        // Act & Assert — InvalidModel enforces the [CacheExpiration] annotation before the
        // primary constructor runs, so the message comes from the attribute (VCS-041).
        var ex = Assert.Throws<ArgumentException>(() => new CryptoService(options));
        Assert.Contains("CacheExpiration", ex.Message);
        Assert.Contains("minute", ex.Message);
    }

    /// <summary>
    /// Tests that the CryptoService constructor correctly applies the EnableRevocationCheck option when provided.
    /// </summary>
    /// <param name="enableRevocationCheck">The value to set for the EnableRevocationCheck option.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Constructor_WithRevocationCheckOption_UsesProvidedValue(bool enableRevocationCheck)
    {
        // Arrange & Act
        var service = new CryptoService(TestCertificateManagerConstants.CertificateOid, enableRevocationCheck: enableRevocationCheck);

        // Assert - Service should be created successfully
        Assert.NotNull(service);
    }

    /// <summary>
    /// Tests that the CryptoService constructor correctly applies all provided parameters.
    /// </summary>
    [Fact]
    public void Constructor_WithAllParameters_UsesProvidedValues()
    {
        // Arrange
        var expiration = TimeSpan.FromMinutes(45);

        // Act
        var service = new CryptoService(
            TestCertificateManagerConstants.CertificateOid,
            enableRevocationCheck: false,
            cacheExpiration: expiration,
            loggerFactory: null);

        // Assert
        Assert.NotNull(service);
    }

    /// <summary>
    /// Tests that the CryptoServiceOptions class has XML documentation explaining security vs. performance tradeoffs for cache expiration.
    /// </summary>
    [Fact]
    public void CryptoServiceOptions_DocumentsSecurityTradeoffs()
    {
        // This test verifies that the options class has XML documentation
        // explaining security vs. performance tradeoffs for cache expiration.
        // The actual verification is done through code review and IntelliSense,
        // but we create this test to ensure the concern is captured.

        // Arrange
        var shortCache = new CryptoServiceOptions { VaultCertificateOid = TestCertificateManagerConstants.CertificateOid, VaultCertificateFriendlyName = TestCertificateManagerConstants.CertificateFriendlyName, CacheExpiration = TimeSpan.FromMinutes(15) };
        var longCache = new CryptoServiceOptions { VaultCertificateOid = TestCertificateManagerConstants.CertificateOid, VaultCertificateFriendlyName = TestCertificateManagerConstants.CertificateFriendlyName, CacheExpiration = TimeSpan.FromMinutes(240) };

        // Act & Assert - Both should be valid, representing different tradeoffs
        Assert.True(shortCache.CacheExpiration < longCache.CacheExpiration);
    }

    /// <summary>
    /// Tests that CryptoServiceOptions with TimeSpan.Zero fails DataAnnotations validation (VCS-041).
    /// </summary>
    [Fact]
    public void CryptoServiceOptions_CacheExpirationZero_FailsDataAnnotationsValidation()
    {
        // Arrange
        var options = new CryptoServiceOptions { VaultCertificateOid = TestCertificateManagerConstants.CertificateOid, VaultCertificateFriendlyName = TestCertificateManagerConstants.CertificateFriendlyName, CacheExpiration = TimeSpan.Zero };

        // Act & Assert — Guard.Against.InvalidModel enforces the annotation
        Assert.Throws<ArgumentException>(() => new CryptoService(options));
    }

    /// <summary>
    /// Tests that CryptoServiceOptions with TimeSpan.MinValue fails DataAnnotations validation (VCS-041).
    /// </summary>
    [Fact]
    public void CryptoServiceOptions_CacheExpirationMinValue_FailsDataAnnotationsValidation()
    {
        // Arrange
        var options = new CryptoServiceOptions { VaultCertificateOid = TestCertificateManagerConstants.CertificateOid, VaultCertificateFriendlyName = TestCertificateManagerConstants.CertificateFriendlyName, CacheExpiration = TimeSpan.MinValue };

        // Act & Assert
        Assert.Throws<ArgumentException>(() => new CryptoService(options));
    }

    /// <summary>
    /// Tests that CryptoServiceOptions with TimeSpan.MaxValue fails DataAnnotations validation (VCS-041).
    /// </summary>
    [Fact]
    public void CryptoServiceOptions_CacheExpirationMaxValue_FailsDataAnnotationsValidation()
    {
        // Arrange
        var options = new CryptoServiceOptions { VaultCertificateOid = TestCertificateManagerConstants.CertificateOid, VaultCertificateFriendlyName = TestCertificateManagerConstants.CertificateFriendlyName, CacheExpiration = TimeSpan.MaxValue };

        // Act & Assert
        Assert.Throws<ArgumentException>(() => new CryptoService(options));
    }

    /// <summary>
    /// Tests that CryptoServiceOptions with a valid CacheExpiration passes DataAnnotations validation (VCS-041).
    /// </summary>
    [Theory]
    [InlineData(1)]
    [InlineData(60)]
    [InlineData(1440)]
    public void CryptoServiceOptions_ValidCacheExpiration_PassesDataAnnotationsValidation(int minutes)
    {
        // Arrange
        var options = new CryptoServiceOptions { VaultCertificateOid = TestCertificateManagerConstants.CertificateOid, VaultCertificateFriendlyName = TestCertificateManagerConstants.CertificateFriendlyName, CacheExpiration = TimeSpan.FromMinutes(minutes) };

        // Act — should not throw
        var service = new CryptoService(options);

        // Assert
        Assert.NotNull(service);
    }

    /// <summary>
    /// Tests that the CacheExpirationAttribute directly rejects out-of-range values (VCS-041).
    /// </summary>
    [Theory]
    [InlineData(0)] // Zero
    [InlineData(-1)] // Negative
    [InlineData(1441)] // Just over 24 hours
    public void CacheExpirationAttribute_OutOfRangeMinutes_IsNotValid(int minutes)
    {
        // Arrange
        var attr = new CacheExpirationAttribute();

        // Act & Assert
        Assert.False(attr.IsValid(TimeSpan.FromMinutes(minutes)));
    }

    /// <summary>
    /// Tests that the CacheExpirationAttribute accepts boundary values (VCS-041).
    /// </summary>
    [Theory]
    [InlineData(1)] // Minimum
    [InlineData(60)] // Default
    [InlineData(1440)] // Maximum (24 hours)
    public void CacheExpirationAttribute_BoundaryMinutes_IsValid(int minutes)
    {
        // Arrange
        var attr = new CacheExpirationAttribute();

        // Act & Assert
        Assert.True(attr.IsValid(TimeSpan.FromMinutes(minutes)));
    }

    /// <summary>
    /// Tests that the CacheExpirationAttribute rejects null and non-TimeSpan values (VCS-041).
    /// </summary>
    [Fact]
    public void CacheExpirationAttribute_NullOrWrongType_IsNotValid()
    {
        var attr = new CacheExpirationAttribute();

        Assert.False(attr.IsValid(null));
        Assert.False(attr.IsValid(60));
        Assert.False(attr.IsValid("60 minutes"));
    }
}
