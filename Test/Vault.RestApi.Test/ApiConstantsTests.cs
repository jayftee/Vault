// <copyright file="ApiConstantsTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.RestApi.Test;

/// <summary>
/// Verifies that <see cref="ApiConstants"/> values are consistent with each other
/// and match the expected API versioning contract.
/// </summary>
public class ApiConstantsTests
{
    [Fact]
    public void Version_IsV1()
    {
        Assert.Equal("v1", ApiConstants.Version);
    }

    [Fact]
    public void RoutePrefix_ContainsVersion()
    {
        Assert.Contains(ApiConstants.Version, ApiConstants.RoutePrefix);
    }

    [Fact]
    public void RoutePrefix_StartsWithSlashApi()
    {
        Assert.StartsWith("/api/", ApiConstants.RoutePrefix);
    }

    [Fact]
    public void RoutePrefix_DoesNotEndWithSlash()
    {
        Assert.False(ApiConstants.RoutePrefix.EndsWith('/'),
            "RoutePrefix should not end with a trailing slash to avoid double-slash in composed routes.");
    }
}
