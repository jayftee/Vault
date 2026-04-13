// <copyright file="GuardAgainstInvalidOidTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;

using Vault.GuardClauses;
using Xunit;

namespace Vault.GuardClauses.Test;

/// <summary>
/// Unit tests for <see cref="GuardClauseExtensions.InvalidOid"/>.
/// VH-008: Ensures OID validation rejects misconfigured strings that would silently satisfy
/// an OID match against non-Vault certificates if only a null/whitespace check were applied.
/// </summary>
public class GuardAgainstInvalidOidTests
{
    [Theory]
    [InlineData("1.3.6.1.4.1")]
    [InlineData("1.3.6.1.4.1.99999.1.1")]
    [InlineData("0.0")]
    [InlineData("2.999")]
    [InlineData("1.39")] // boundary: first arc 1, second arc exactly 39 — valid
    [InlineData("0.39")] // boundary: first arc 0, second arc exactly 39 — valid
    [InlineData("2.40")] // first arc 2 is NOT subject to the <=39 restriction
    [InlineData("2.0")]
    [InlineData("2.5.4.3")]
    public void InvalidOid_ValidOidString_ReturnsInput(string input)
    {
        var result = Guard.Against.InvalidOid(input, nameof(input));

        Assert.Equal(input, result);
    }

    [Theory]
    [InlineData("not.an.oid")] // non-numeric arcs
    [InlineData("TLS Server Auth")] // descriptive name, no dots, not numeric
    [InlineData("1.2.840.10045.4.3.x")] // trailing non-numeric arc
    [InlineData("3.4.5")] // first arc > 2
    [InlineData("1.40")] // first arc 1, second arc > 39 (ASN.1 violation)
    [InlineData("0.40")] // first arc 0, second arc > 39 (ASN.1 violation) — symmetric with 1.40
    [InlineData("1")] // only one arc — no dot separator
    [InlineData("1..2")] // double dot — empty middle arc
    [InlineData(".1.2")] // leading dot — empty first arc
    [InlineData("1.2.")] // trailing dot — empty last arc
    [InlineData("-1.2")] // negative arc expressed with minus sign
    [InlineData("1a.2")] // alphanumeric arc
    [InlineData("1.2 .3")] // arc with embedded space
    public void InvalidOid_InvalidOidString_ThrowsArgumentException(string input)
    {
        Assert.Throws<ArgumentException>(() => Guard.Against.InvalidOid(input, nameof(input)));
    }

    [Fact]
    public void InvalidOid_NullInput_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => Guard.Against.InvalidOid(null!, "parameterName"));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public void InvalidOid_WhiteSpaceOrEmpty_ThrowsArgumentException(string input)
    {
        Assert.Throws<ArgumentException>(() => Guard.Against.InvalidOid(input, "parameterName"));
    }

    [Fact]
    public void InvalidOid_CustomMessage_IncludedInException()
    {
        const string customMessage = "OID must match the Vault certificate OID.";

        var ex = Assert.Throws<ArgumentException>(
            () => Guard.Against.InvalidOid("not-an-oid", "parameterName", customMessage));

        Assert.Contains(customMessage, ex.Message);
    }

    [Fact]
    public void InvalidOid_DefaultMessage_IncludesParameterName()
    {
        var ex = Assert.Throws<ArgumentException>(
            () => Guard.Against.InvalidOid("bad", "myOidParam"));

        Assert.Equal("myOidParam", ex.ParamName);
    }
}
