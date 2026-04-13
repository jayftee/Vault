// <copyright file="CachedEntry.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Crypto.Models;

/// <summary>
/// Wrapper for cache entries that tracks creation time for expiration.
/// Used by CryptoService to manage certificate cache lifecycle.
/// </summary>
internal sealed class CachedEntry
{
    /// <summary>
    /// Initializes a new instance of the <see cref="CachedEntry"/> class.
    /// </summary>
    /// <param name="lazyPair">The lazy-loaded cached RSA pair reference.</param>
    public CachedEntry(Lazy<CachedRsaPairRef> lazyPair)
    {
        LazyPair = lazyPair ?? throw new ArgumentNullException(nameof(lazyPair));
        CreatedAt = DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Gets the lazy-loaded cached RSA pair reference.
    /// </summary>
    public Lazy<CachedRsaPairRef> LazyPair { get; }

    /// <summary>
    /// Gets the timestamp when this cache entry was created.
    /// Used to determine when the entry should expire.
    /// </summary>
    public DateTimeOffset CreatedAt { get; }
}
