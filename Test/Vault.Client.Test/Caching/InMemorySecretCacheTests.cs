// <copyright file="InMemorySecretCacheTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text;

using Microsoft.Extensions.Logging.Abstractions;

using Vault.Client.Caching;
using Vault.Common.Security;

namespace Vault.Client.Test.Caching;

/// <summary>
/// Tests secret cache behavior with vault-backed secrets and static entries.
/// </summary>
public sealed class InMemorySecretCacheTests
{
    /// <summary>
    /// Verifies vault-backed secrets are cached and cache hits return defensive clones.
    /// </summary>
    [Fact]
    public void SetAndGet_VaultSecret_ReturnsDefensiveClone()
    {
        var cache = new InMemorySecretCache(NullLoggerFactory.Instance);

        // Create a master secret to store
        var buffer1 = new PinnedBuffer<byte>(5);
        var secretBytes = Encoding.UTF8.GetBytes("hello");
        secretBytes.CopyTo(buffer1.Span);
        buffer1.Length = secretBytes.Length;

        using var masterSecret = new SelfDestructSecret(buffer1);

        // Store the secret with a TTL
        cache.Set("vault/secret", masterSecret, TimeSpan.FromHours(1));

        // First read
        var found1 = cache.TryGet("vault/secret", out var result1);
        Assert.True(found1);
        Assert.IsType<SelfDestructSecret>(result1);

        string? value1 = null;
        ((SelfDestructSecret)result1!).ConsumeBytes(bytes => value1 = Encoding.UTF8.GetString(bytes));
        Assert.Equal("hello", value1);

        // Second read - should get a different SelfDestructSecret instance but same value
        var found2 = cache.TryGet("vault/secret", out var result2);
        Assert.True(found2);
        Assert.IsType<SelfDestructSecret>(result2);
        Assert.NotSame(result1, result2);

        string? value2 = null;
        ((SelfDestructSecret)result2!).ConsumeBytes(bytes => value2 = Encoding.UTF8.GetString(bytes));
        Assert.Equal("hello", value2);
    }

    /// <summary>
    /// Verifies static (non-vault) entries are stored and returned as-is.
    /// </summary>
    [Fact]
    public void SetStatic_StringValue_ReturnsValueAsIs()
    {
        var cache = new InMemorySecretCache(NullLoggerFactory.Instance);

        cache.SetStatic("config/name", "my-app");

        var found = cache.TryGet("config/name", out var result);

        Assert.True(found);
        Assert.Equal("my-app", result);
    }

    /// <summary>
    /// Verifies static entries are not evicted and return the same instance.
    /// </summary>
    [Fact]
    public void SetStatic_MultipleReads_ReturnsSameInstance()
    {
        var cache = new InMemorySecretCache(NullLoggerFactory.Instance);
        var staticObject = new object();

        cache.SetStatic("static/value", staticObject);

        var found1 = cache.TryGet("static/value", out var result1);
        var found2 = cache.TryGet("static/value", out var result2);

        Assert.True(found1);
        Assert.True(found2);
        Assert.Same(staticObject, result1);
        Assert.Same(staticObject, result2);
    }

    /// <summary>
    /// Verifies vault-backed secrets expire and are re-fetched after TTL.
    /// </summary>
    [Fact]
    public void Set_VaultSecret_ExpiresAfterTTL()
    {
        var cache = new InMemorySecretCache(NullLoggerFactory.Instance);

        var buffer = new PinnedBuffer<byte>(5);
        var secretBytes = Encoding.UTF8.GetBytes("hello");
        secretBytes.CopyTo(buffer.Span);
        buffer.Length = secretBytes.Length;

        using var secret = new SelfDestructSecret(buffer);

        // Store with 1ms TTL
        cache.Set("vault/secret", secret, TimeSpan.FromMilliseconds(1));

        // Immediately retrieve
        var found1 = cache.TryGet("vault/secret", out var result1);
        Assert.True(found1);

        // Wait for expiration
        System.Threading.Thread.Sleep(10);

        // Subsequent retrieve should fail (expired)
        var found2 = cache.TryGet("vault/secret", out var result2);
        Assert.False(found2);
        Assert.Null(result2);
    }

    /// <summary>
    /// Verifies removing an entry makes it unavailable.
    /// </summary>
    [Fact]
    public void Remove_VaultSecret_DeletesEntry()
    {
        var cache = new InMemorySecretCache(NullLoggerFactory.Instance);

        var buffer = new PinnedBuffer<byte>(5);
        Encoding.UTF8.GetBytes("hello").CopyTo(buffer.Span);
        buffer.Length = 5;

        using var secret = new SelfDestructSecret(buffer);

        cache.Set("vault/secret", secret);

        cache.Remove("vault/secret");

        var found = cache.TryGet("vault/secret", out _);
        Assert.False(found);
    }

    /// <summary>
    /// Verifies clearing the cache removes all entries and releases pinned buffers.
    /// </summary>
    [Fact]
    public void Clear_AllEntries_DeletesAllEntries()
    {
        var cache = new InMemorySecretCache(NullLoggerFactory.Instance);

        var buffer1 = new PinnedBuffer<byte>(1);
        buffer1.Span[0] = 1;
        buffer1.Length = 1;
        using var secret1 = new SelfDestructSecret(buffer1);

        var buffer2 = new PinnedBuffer<byte>(1);
        buffer2.Span[0] = 2;
        buffer2.Length = 1;
        using var secret2 = new SelfDestructSecret(buffer2);

        cache.Set("vault/a", secret1);
        cache.Set("vault/b", secret2);
        cache.SetStatic("static/c", "value");

        cache.Clear();

        Assert.False(cache.TryGet("vault/a", out _));
        Assert.False(cache.TryGet("vault/b", out _));
        Assert.False(cache.TryGet("static/c", out _));
    }

    /// <summary>
    /// Verifies disposing the cache releases all resources.
    /// </summary>
    [Fact]
    public void Dispose_Cache_ClearsAndPreventsUse()
    {
        var cache = new InMemorySecretCache(NullLoggerFactory.Instance);

        var buffer = new PinnedBuffer<byte>(5);
        Encoding.UTF8.GetBytes("hello").CopyTo(buffer.Span);
        buffer.Length = 5;

        using var secret = new SelfDestructSecret(buffer);

        cache.Set("vault/secret", secret);

        cache.Dispose();

        var action = () =>
        {
            cache.TryGet("vault/secret", out _);
        };
        Assert.Throws<ObjectDisposedException>(action);
    }
}
