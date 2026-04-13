// <copyright file="RequestCorrelation.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Common.Correlation;

/// <summary>
/// Mutable scoped implementation of <see cref="IRequestCorrelation"/>.
/// Registered as <c>Scoped</c> in DI and populated by the entry point
/// (RestApi middleware or CLI startup) before any downstream services run.
/// </summary>
public sealed class RequestCorrelation : IRequestCorrelation
{
    /// <inheritdoc/>
    public string RequestId { get; set; } = Guid.NewGuid().ToString();

    /// <inheritdoc/>
    public string? UserName { get; set; }
}
