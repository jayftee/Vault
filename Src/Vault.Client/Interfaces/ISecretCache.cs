// <copyright file="ISecretCache.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Common.Security;

namespace Vault.Client.Interfaces;

/// <summary>
/// Stores secret payloads using defensive copies and controlled zeroization.
/// </summary>
public interface ISecretCache : IDisposable
{
    /// <summary>
    /// Attempts to get a cached secret as a fresh SelfDestructSecret.
    /// For vault-backed secrets, returns a new SelfDestructSecret wrapping a cloned PinnedBuffer.
    /// For static entries, returns the raw cached value as an object.
    /// </summary>
    /// <param name="cacheKey">Cache key.</param>
    /// <param name="value">SelfDestructSecret for vault-backed, or raw value for static entries.</param>
    /// <returns><see langword="true"/> when found and not expired; otherwise <see langword="false"/>.</returns>
    bool TryGet(string cacheKey, out object? value);

    /// <summary>
    /// Caches a secret wrapped in SelfDestructSecret (vault-backed entry).
    /// The cache takes ownership of the buffer and manages its lifetime.
    /// </summary>
    /// <param name="cacheKey">Cache key.</param>
    /// <param name="secret">Secret wrapped in SelfDestructSecret.</param>
    /// <param name="ttl">Time-to-live for vault-backed secrets; static entries are never evicted.</param>
    void Set(string cacheKey, SelfDestructSecret secret, TimeSpan? ttl = null);

    /// <summary>
    /// Caches a static value (string, int, bool, JSON) loaded from the template.
    /// Static entries are never evicted.
    /// </summary>
    /// <param name="cacheKey">Cache key.</param>
    /// <param name="value">Raw value (string, int, bool, JsonElement, etc.).</param>
    void SetStatic(string cacheKey, object? value);
}
