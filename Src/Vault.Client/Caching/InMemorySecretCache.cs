// <copyright file="InMemorySecretCache.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Collections.Concurrent;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using Vault.Client.Interfaces;
using Vault.Common.Security;

namespace Vault.Client.Caching;

/// <summary>
/// In-memory secret cache that stores vault-backed secrets in pinned buffers with TTL eviction,
/// and static values permanently.
/// </summary>
public sealed class InMemorySecretCache : ISecretCache
{
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.Ordinal);
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<InMemorySecretCache> _logger;
    private bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemorySecretCache"/> class.
    /// </summary>
    /// <param name="loggerFactory">Logger factory.</param>
    public InMemorySecretCache(ILoggerFactory? loggerFactory)
    {
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<InMemorySecretCache>();
    }

    /// <inheritdoc/>
    public bool TryGet(string cacheKey, out object? value)
    {
        ThrowIfDisposed();
        ValidateCacheKey(cacheKey);

        if (_cache.TryGetValue(cacheKey, out var entry))
        {
            // Check TTL expiration for vault-backed secrets
            if (entry.ExpiresAt.HasValue && DateTime.UtcNow >= entry.ExpiresAt.Value)
            {
                _logger.LogDebug("Cache entry expired for key '{CacheKey}'.", cacheKey);
                if (_cache.TryRemove(cacheKey, out var expiredEntry) && expiredEntry.Value is PinnedBuffer<byte> pinnedBuffer)
                {
                    pinnedBuffer.Dispose();
                }

                value = null;
                return false;
            }

            // For vault-backed secrets (PinnedBuffer), clone into a new buffer and wrap in SelfDestructSecret
            if (entry.Value is PinnedBuffer<byte> masterBuffer && !entry.IsStatic)
            {
                var clonedBuffer = new PinnedBuffer<byte>(masterBuffer.Length);
                masterBuffer.Span.CopyTo(clonedBuffer.Span);
                clonedBuffer.Length = masterBuffer.Length;
                value = new SelfDestructSecret(clonedBuffer);
                _logger.LogDebug("Returned cloned SelfDestructSecret for vault secret key '{CacheKey}'.", cacheKey);
                return true;
            }

            // For static entries, return the raw value as-is
            value = entry.Value;
            _logger.LogDebug("Returned cached static value for key '{CacheKey}'.", cacheKey);
            return true;
        }

        value = null;
        return false;
    }

    /// <inheritdoc/>
    public void Set(string cacheKey, SelfDestructSecret secret, TimeSpan? ttl = null)
    {
        ThrowIfDisposed();
        ValidateCacheKey(cacheKey);
        ArgumentNullException.ThrowIfNull(secret);

        PinnedBuffer<byte>? masterBuffer = null;

        // Extract the buffer from the SelfDestructSecret by consuming it once
        secret.ConsumeBytes(bytes =>
        {
            // Create master pinned buffer and copy bytes
            masterBuffer = new PinnedBuffer<byte>(bytes.Length);
            bytes.CopyTo(masterBuffer.Span);
            masterBuffer.Length = bytes.Length;
        });

        if (masterBuffer == null)
        {
            throw new InvalidOperationException("Failed to extract bytes from SelfDestructSecret.");
        }

        var expiresAt = ttl.HasValue ? DateTime.UtcNow.Add(ttl.Value) : (DateTime?)null;
        var entry = new CacheEntry
        {
            Value = masterBuffer,
            IsStatic = false,
            ExpiresAt = expiresAt,
        };

        _cache.AddOrUpdate(
            cacheKey,
            addValueFactory: _ => entry,
            updateValueFactory: (_, existing) =>
            {
                // Dispose old vault-backed entry if exists
                if (existing.Value is PinnedBuffer<byte> oldBuffer && !existing.IsStatic)
                {
                    oldBuffer.Dispose();
                }

                return entry;
            });

        var ttlInfo = ttl.HasValue ? $" with TTL {ttl.Value.TotalSeconds}s" : string.Empty;
        _logger.LogDebug("Cached vault-backed secret for key '{CacheKey}'{TtlInfo}.", cacheKey, ttlInfo);
    }

    /// <inheritdoc/>
    public void SetStatic(string cacheKey, object? value)
    {
        ThrowIfDisposed();
        ValidateCacheKey(cacheKey);

        var entry = new CacheEntry
        {
            Value = value,
            IsStatic = true,
            ExpiresAt = null, // Static entries never expire
        };

        _cache.AddOrUpdate(
            cacheKey,
            addValueFactory: _ => entry,
            updateValueFactory: (_, existing) =>
            {
                // Dispose old entry if it was a vault-backed secret
                if (existing.Value is PinnedBuffer<byte> oldBuffer && !existing.IsStatic)
                {
                    oldBuffer.Dispose();
                }

                return entry;
            });

        _logger.LogDebug("Cached static value for key '{CacheKey}'.", cacheKey);
    }

    /// <summary>
    /// Removes one cached entry and disposes vault-backed secret buffers.
    /// </summary>
    /// <param name="cacheKey">Cache key.</param>
    public void Remove(string cacheKey)
    {
        ThrowIfDisposed();
        ValidateCacheKey(cacheKey);

        if (_cache.TryRemove(cacheKey, out var entry))
        {
            if (entry.Value is PinnedBuffer<byte> buffer)
            {
                buffer.Dispose();
            }

            _logger.LogDebug("Secret cache entry removed for key '{CacheKey}'.", cacheKey);
        }
    }

    /// <summary>
    /// Clears all cache entries and disposes vault-backed secret buffers.
    /// </summary>
    public void Clear()
    {
        ThrowIfDisposed();

        foreach (var key in _cache.Keys)
        {
            if (_cache.TryRemove(key, out var entry))
            {
                if (entry.Value is PinnedBuffer<byte> buffer)
                {
                    buffer.Dispose();
                }
            }
        }

        _logger.LogInformation("Secret cache cleared.");
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        Clear();
        _disposed = true;
    }

    private static void ValidateCacheKey(string cacheKey)
    {
        if (string.IsNullOrWhiteSpace(cacheKey))
        {
            throw new ArgumentException("cacheKey cannot be null or whitespace.", nameof(cacheKey));
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    private sealed class CacheEntry
    {
        public required object? Value { get; init; }

        public required bool IsStatic { get; init; }

        public required DateTime? ExpiresAt { get; init; }
    }
}
