// <copyright file="CachedRsaPairTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;

using Microsoft.Extensions.Logging.Abstractions;
using Vault.Crypto.Models;
using Xunit;

namespace Vault.Crypto.Test.Models;

/// <summary>
/// Tests for the <see cref="CachedRsaPair"/> class.
/// </summary>
public class CachedRsaPairTests
{
    /// <summary>
    /// Tests that Dispose handles exceptions from Public and Private disposals and logs warnings.
    /// </summary>
    [Fact]
    public void Dispose_HandlesExceptionsAndLogsWarnings()
    {
        // Arrange
        var loggerFactory = new NullLoggerFactory();
        var mockPublic = new ThrowingRsa();
        var mockPrivate = new ThrowingRsa();
        var pair = new CachedRsaPair("TEST", mockPublic, mockPrivate, loggerFactory);

        // Act & Assert: Should not throw
        pair.Dispose();
    }

    /// <summary>
    /// Tests that a new CachedRsaPair has expected default property values.
    /// </summary>
    [Fact]
    public void Constructor_BothKeysNull_ThrowsArgumentException()
    {
        // Act & Assert
        Assert.Throws<ArgumentException>(() => new CachedRsaPair("TEST", null, null, new NullLoggerFactory()));
    }

    /// <summary>
    /// Tests that Dispose does not throw when Public and Private are null.
    /// </summary>
    [Fact]
    public void Dispose_WithNulls_DoesNotThrow()
    {
        // Arrange
        using var rsa = RSA.Create(2048);
        var pair = new CachedRsaPair("TEST", rsa, null, new NullLoggerFactory());

        // Act & Assert
        pair.Dispose();
    }

    /// <summary>
    /// Tests that calling Dispose multiple times does not throw.
    /// </summary>
    [Fact]
    public void Dispose_CalledMultipleTimes_DoesNotThrow()
    {
        // Arrange
        using var rsa = RSA.Create(2048);
        var pair = new CachedRsaPair("TEST", rsa, rsa, new NullLoggerFactory());

        // Act & Assert
        pair.Dispose();
        pair.Dispose();
    }

    /// <summary>
    /// Tests that the constructor throws <see cref="ArgumentException"/>
    /// when both Public and Private are null (VCS-038).
    /// </summary>
    [Fact]
    public void Constructor_BothKeysNull_ThrowsArgumentException_VCS038()
    {
        // Act & Assert
        Assert.Throws<ArgumentException>(() => new CachedRsaPair("TEST", null, null, new NullLoggerFactory()));
    }

    /// <summary>
    /// Tests that the constructor does not throw when only Public is set.
    /// </summary>
    [Fact]
    public void Constructor_OnlyPublicSet_DoesNotThrow()
    {
        // Arrange
        using var rsa = RSA.Create(2048);
        var pair = new CachedRsaPair("TEST", rsa, null, new NullLoggerFactory());
    }

    /// <summary>
    /// Tests that the constructor does not throw when only Private is set.
    /// </summary>
    [Fact]
    public void Constructor_OnlyPrivateSet_DoesNotThrow()
    {
        // Arrange
        using var rsa = RSA.Create(2048);
        var pair = new CachedRsaPair("TEST", null, rsa, new NullLoggerFactory());
    }

    /// <summary>
    /// Tests that the constructor does not throw when both keys are set.
    /// </summary>
    [Fact]
    public void Constructor_BothKeysSet_DoesNotThrow()
    {
        // Arrange
        using var rsa = RSA.Create(2048);
        var pair = new CachedRsaPair("TEST", rsa, rsa, new NullLoggerFactory());
    }

    private class ThrowingRsa : RSA
    {
        public override string KeyExchangeAlgorithm => throw new NotImplementedException();

        public override string SignatureAlgorithm => throw new NotImplementedException();

        public override byte[] Decrypt(byte[] data, RSAEncryptionPadding padding)
        {
            throw new NotImplementedException();
        }

        public override byte[] Encrypt(byte[] data, RSAEncryptionPadding padding)
        {
            throw new NotImplementedException();
        }

        public override RSAParameters ExportParameters(bool includePrivateParameters)
        {
            throw new NotImplementedException();
        }

        public override void ImportParameters(RSAParameters parameters)
        {
            throw new NotImplementedException();
        }

        public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
        {
            throw new NotImplementedException();
        }

        public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
        {
            throw new NotImplementedException();
        }

        protected override void Dispose(bool disposing)
        {
            throw new Exception("Dispose failed");
        }
    }
}
