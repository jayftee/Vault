// <copyright file="VaultUriParserTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging.Abstractions;

using Vault.Client.Services;

namespace Vault.Client.Test.Services;

/// <summary>
/// Tests URI parsing rules for vault references.
/// </summary>
public sealed class VaultUriParserTests
{
    /// <summary>
    /// Verifies type segments are silently ignored during parsing.
    /// </summary>
    [Fact]
    public void Parse_WithExplicitType_IgnoresTypeSegment()
    {
        var parser = new VaultUriParser(NullLoggerFactory.Instance);

        var result = parser.Parse("vault://potato/carrot/json");

        Assert.Equal("potato", result.VaultName);
        Assert.Equal("carrot", result.SecretName);
    }

    /// <summary>
    /// Verifies URIs without type segments parse correctly.
    /// </summary>
    [Fact]
    public void Parse_WithoutType_Succeeds()
    {
        var parser = new VaultUriParser(NullLoggerFactory.Instance);

        var result = parser.Parse("vault://potato/carrot");

        Assert.Equal("potato", result.VaultName);
        Assert.Equal("carrot", result.SecretName);
    }

    /// <summary>
    /// Verifies invalid URI inputs throw parsing exceptions.
    /// </summary>
    /// <param name="value">Vault URI value to validate.</param>
    [Theory]
    [InlineData("vault://")]
    [InlineData("vault://potato")]
    [InlineData("http://potato/carrot")]
    public void Parse_InvalidFormat_Throws(string value)
    {
        var parser = new VaultUriParser(NullLoggerFactory.Instance);

        Assert.ThrowsAny<Exception>(() => parser.Parse(value));
    }
}
