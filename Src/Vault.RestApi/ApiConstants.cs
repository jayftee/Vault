// <copyright file="ApiConstants.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.RestApi;

/// <summary>
/// Centralises API versioning literals so route prefixes, context mappers, and
/// location headers all stay in sync when the version changes.
/// </summary>
internal static class ApiConstants
{
    /// <summary>The current API version token (e.g. passed in <c>RequestContext</c>).</summary>
    public const string Version = "v1";

    /// <summary>The base URL prefix shared by all versioned API routes.</summary>
    public const string RoutePrefix = "/api/v1";
}
