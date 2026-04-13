// <copyright file="IRequestCorrelation.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Common.Correlation;

/// <summary>
/// Provides the correlation identifier and caller identity for the current request scope.
/// Set once at the entry point (RestApi middleware or CLI startup) and consumed by any
/// layer that needs to associate its work with the originating request.
/// </summary>
public interface IRequestCorrelation
{
    /// <summary>
    /// Gets the unique identifier for the current request.
    /// Populated from the <c>X-Correlation-ID</c> request header when available,
    /// otherwise a new GUID generated at the entry point.
    /// </summary>
    string RequestId { get; }

    /// <summary>
    /// Gets the authenticated caller's username, or <see langword="null"/> when unavailable.
    /// </summary>
    string? UserName { get; }
}
