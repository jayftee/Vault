// <copyright file="IVaultConfig.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Client.Interfaces;

/// <summary>
/// Represents a loaded JSON template with lazy vault secret resolution.
/// </summary>
public interface IVaultConfig
{
    /// <summary>
    /// Gets a configuration value without type conversion.
    /// </summary>
    /// <remarks>
    /// Vault-backed secrets are returned as <see cref="Vault.Common.Security.SelfDestructSecret"/> instances.
    /// Callers should check the return type using pattern matching: <c>if (value is SelfDestructSecret secret) { ... }</c>
    /// Static configuration entries return their native JSON types (string, int, bool, double, etc.) or objects.
    /// </remarks>
    /// <param name="key">Configuration key.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The resolved value (SelfDestructSecret for vault-backed, or the native JSON value).</returns>
    Task<object?> GetValueAsync(string key, CancellationToken cancellationToken = default);

    /// <summary>
    /// Prefetches secret-backed keys into cache.
    /// </summary>
    /// <param name="keys">Keys to prefetch.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A task representing asynchronous completion.</returns>
    Task PrefetchAsync(IEnumerable<string> keys, CancellationToken cancellationToken = default);
}
