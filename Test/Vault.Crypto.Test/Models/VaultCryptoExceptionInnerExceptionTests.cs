// <copyright file="VaultCryptoExceptionInnerExceptionTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Reflection;

using Vault.Crypto.Exceptions;
using Xunit;

namespace Vault.Crypto.Test.Models;

/// <summary>
/// Tests for VaultCryptoException information leakage prevention (VH-002 / IL-001).
/// Verifies that no inner exception is ever exposed to external callers.
/// </summary>
public class VaultCryptoExceptionInnerExceptionTests
{
    /// <summary>
    /// VH-002: Verifies the only constructor is the single-arg (correlationId) constructor.
    /// No constructor accepting an inner exception should exist — not even an internal one.
    /// </summary>
    [Fact]
    public void ConstructorSurface_OnlyCorrelationIdConstructorExists()
    {
        // Act — check ALL constructors (public + non-public)
        var allCtors = typeof(VaultCryptoException)
            .GetConstructors(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);

        var innerExceptionCtor = allCtors
            .FirstOrDefault(c =>
            {
                var p = c.GetParameters();
                return p.Any(param => param.ParameterType == typeof(Exception));
            });

        // Assert — no constructor accepts an Exception parameter
        Assert.Null(innerExceptionCtor);
    }

    /// <summary>
    /// VH-002: Verifies the public constructor surface is exactly one constructor (string correlationId).
    /// </summary>
    [Fact]
    public void ConstructorSurface_ExactlyOnePublicConstructor()
    {
        // Act
        var publicCtors = typeof(VaultCryptoException)
            .GetConstructors(BindingFlags.Public | BindingFlags.Instance);

        // Assert
        Assert.Single(publicCtors);
        var parameters = publicCtors[0].GetParameters();
        Assert.Single(parameters);
        Assert.Equal(typeof(string), parameters[0].ParameterType);
        Assert.Equal("correlationId", parameters[0].Name);
    }

    /// <summary>
    /// Verifies the exception carries only sanitized information — no inner exception.
    /// </summary>
    [Fact]
    public void Constructor_WithCorrelationId_StoresOnlyCorrelationId()
    {
        // Arrange
        const string correlationId = "TEST-CORRELATION-123";

        // Act
        var vaultException = new VaultCryptoException(correlationId);

        // Assert
        Assert.Equal(correlationId, vaultException.CorrelationId);
        Assert.Equal(correlationId, vaultException.Data["CorrelationId"]);
        Assert.Equal("Cryptographic operation failed. Contact support with the correlation ID for details.", vaultException.Message);
        Assert.False(vaultException.Data.Contains("InnerExceptionType"));
        Assert.Null(vaultException.InnerException);
    }

    /// <summary>
    /// VH-002: Verifies the exception message is always generic regardless of correlation ID content.
    /// </summary>
    [Fact]
    public void Constructor_MessageIsAlwaysGeneric()
    {
        // Arrange — use a correlation ID that looks like an error message
        const string correlationId = "RSA key size mismatch — 1024 bits";

        // Act
        var vaultException = new VaultCryptoException(correlationId);

        // Assert — message is the fixed generic string, not the correlation ID
        Assert.Equal(
            "Cryptographic operation failed. Contact support with the correlation ID for details.",
            vaultException.Message);
    }

    /// <summary>
    /// VH-002: Verifies InnerException is always null — no information oracle possible.
    /// </summary>
    [Fact]
    public void Constructor_InnerExceptionIsAlwaysNull()
    {
        // Act
        var vaultException = new VaultCryptoException("CORR-001");

        // Assert
        Assert.Null(vaultException.InnerException);
    }

    /// <summary>
    /// VH-002: Verifies Data dictionary contains only CorrelationId — no extra keys that
    /// could leak internal state.
    /// </summary>
    [Fact]
    public void Constructor_DataContainsOnlyCorrelationId()
    {
        // Act
        var vaultException = new VaultCryptoException("CORR-002");

        // Assert
        Assert.Single(vaultException.Data);
        Assert.True(vaultException.Data.Contains("CorrelationId"));
        Assert.Equal("CORR-002", vaultException.Data["CorrelationId"]);
    }
}
