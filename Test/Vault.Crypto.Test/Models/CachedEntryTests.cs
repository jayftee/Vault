// <copyright file="CachedEntryTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Collections.Concurrent;
using System.Security.Cryptography;

using Microsoft.Extensions.Logging.Abstractions;
using Vault.Crypto.Models;
using Xunit;

namespace Vault.Crypto.Test.Models;

/// <summary>
/// Unit tests for <see cref="CachedEntry"/> cache entry wrapper.
/// </summary>
public class CachedEntryTests
{
    /// <summary>
    /// Tests that the <see cref="CachedEntry"/> constructor throws <see cref="ArgumentNullException"/> when passed a null lazy pair.
    /// </summary>
    [Fact]
    public void Constructor_WithNullLazyPair_ThrowsArgumentNullException()
    {
        // Act & Assert
        Assert.Throws<ArgumentNullException>(() => new CachedEntry(null!));
    }

    /// <summary>
    /// Tests that the <see cref="CachedEntry"/> constructor sets <c>CreatedAt</c> to the current time.
    /// </summary>
    [Fact]
    public void Constructor_SetsCreatedAtToCurrentTime()
    {
        // Arrange
        var beforeCreation = DateTimeOffset.UtcNow;
        var lazyPair = new Lazy<CachedRsaPairRef>(() =>
            new CachedRsaPairRef(new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance), NullLoggerFactory.Instance));

        // Act
        var entry = new CachedEntry(lazyPair);
        var afterCreation = DateTimeOffset.UtcNow;

        // Assert
        Assert.InRange(entry.CreatedAt, beforeCreation, afterCreation);
    }

    /// <summary>
    /// Tests that the <see cref="CachedEntry"/> constructor stores the provided lazy pair without evaluating it.
    /// </summary>
    [Fact]
    public void LazyPair_ReturnsProvidedLazy()
    {
        // Arrange
        var pair = new CachedRsaPair("TEST123", null, RSA.Create(2048), NullLoggerFactory.Instance);
        var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance);
        var lazyPair = new Lazy<CachedRsaPairRef>(() => refWrapper);

        // Act
        var entry = new CachedEntry(lazyPair);

        // Assert
        Assert.Same(lazyPair, entry.LazyPair);
        Assert.Equal("TEST123", entry.LazyPair.Value.Pair.Thumbprint);

        // Cleanup
        refWrapper.Dispose();
    }

    /// <summary>
    /// Tests that the <see cref="CachedEntry"/> constructor sets <c>CreatedAt</c> to a fixed time and does not change on subsequent accesses.
    /// </summary>
    [Fact]
    public void CreatedAt_IsImmutable()
    {
        // Arrange
        var lazyPair = new Lazy<CachedRsaPairRef>(() =>
            new CachedRsaPairRef(new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance), NullLoggerFactory.Instance));
        var entry = new CachedEntry(lazyPair);
        var originalTime = entry.CreatedAt;

        // Act - Wait a bit
#pragma warning disable xUnit1031 // Do not use blocking task operations in test method
        Task.Delay(50).Wait();
#pragma warning restore xUnit1031 // Do not use blocking task operations in test method

        // Assert - CreatedAt should not change
        Assert.Equal(originalTime, entry.CreatedAt);
    }

    /// <summary>
    /// Tests that the <see cref="CachedEntry"/> constructor does not evaluate the lazy pair upon instantiation.
    /// </summary>
    [Fact]
    public void Constructor_WithValidLazy_StoresLazyWithoutEvaluation()
    {
        // Arrange
        bool evaluated = false;
        var lazyPair = new Lazy<CachedRsaPairRef>(() =>
        {
            evaluated = true;
            return new CachedRsaPairRef(new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance), NullLoggerFactory.Instance);
        });

        // Act
        var entry = new CachedEntry(lazyPair);

        // Assert - Lazy should not be evaluated yet
        Assert.False(evaluated);
        Assert.NotNull(entry.LazyPair);
    }

    /// <summary>
    /// VCS-082: Verifies that a CachedEntry backed by a Lazy with PublicationOnly mode
    /// does not permanently cache an exception. A transient factory failure should allow
    /// a subsequent .Value call (on a fresh Lazy) to succeed.
    /// </summary>
    [Fact]
    public void PublicationOnly_TransientFailure_DoesNotPoisonLazy()
    {
        // Arrange — simulate a factory that fails on the first call, then succeeds.
        int callCount = 0;
        var lazy = new Lazy<CachedRsaPairRef>(
            () =>
            {
                callCount++;
                if (callCount == 1)
                {
                    throw new InvalidOperationException("Transient failure");
                }

                return new CachedRsaPairRef(new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance), NullLoggerFactory.Instance);
            },
            LazyThreadSafetyMode.PublicationOnly);

        var entry = new CachedEntry(lazy);

        // Act — first access should throw
        Assert.Throws<InvalidOperationException>(() => entry.LazyPair.Value);

        // Act — second access should re-execute the factory and succeed
        var result = entry.LazyPair.Value;

        // Assert
        Assert.NotNull(result);
        Assert.NotNull(result.Pair);
        Assert.Equal(2, callCount);

        // Cleanup
        result.Dispose();
    }

    /// <summary>
    /// VCS-082: Verifies that the default ExecutionAndPublication mode permanently caches
    /// exceptions, proving the need for PublicationOnly. This is a characterization test.
    /// </summary>
    [Fact]
    public void ExecutionAndPublication_TransientFailure_PermanentlyPoisonsLazy()
    {
        // Arrange — factory that fails once, then would succeed.
        int callCount = 0;
        var lazy = new Lazy<CachedRsaPairRef>(
            () =>
            {
                callCount++;
                if (callCount == 1)
                {
                    throw new InvalidOperationException("Transient failure");
                }

                return new CachedRsaPairRef(new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance), NullLoggerFactory.Instance);
            },
            LazyThreadSafetyMode.ExecutionAndPublication);

        var entry = new CachedEntry(lazy);

        // Act — first access throws
        Assert.Throws<InvalidOperationException>(() => entry.LazyPair.Value);

        // Act — second access ALSO throws with the cached exception (factory is never re-called)
        Assert.Throws<InvalidOperationException>(() => entry.LazyPair.Value);

        // Assert — factory was only called once; the exception was cached permanently
        Assert.Equal(1, callCount);
    }

    /// <summary>
    /// VCS-082: Verifies the ConcurrentDictionary + Lazy(PublicationOnly) pattern used by
    /// CryptoService.GetOrAddAsync — after a transient failure, the poisoned entry is removed
    /// from the dictionary and the next GetOrAdd produces a fresh Lazy whose factory succeeds.
    /// </summary>
    [Fact]
    public void GetOrAddPattern_TransientFailureThenRecovery_Succeeds()
    {
        // Arrange — simulate the _cache dictionary and a factory that fails once
        var cache = new ConcurrentDictionary<string, CachedEntry>();
        int factoryCallCount = 0;
        const string cacheKey = "thumbprint:bindingId";

        CachedEntry CreateEntry()
        {
            return new CachedEntry(new Lazy<CachedRsaPairRef>(
                () =>
                {
                    int call = Interlocked.Increment(ref factoryCallCount);
                    if (call == 1)
                    {
                        throw new InvalidOperationException("Transient cert-store failure");
                    }

                    return new CachedRsaPairRef(new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance), NullLoggerFactory.Instance);
                },
                LazyThreadSafetyMode.PublicationOnly));
        }

        // Act 1 — first attempt: GetOrAdd + .Value throws
        var entry1 = cache.GetOrAdd(cacheKey, _ => CreateEntry());
        Assert.Throws<InvalidOperationException>(() => entry1.LazyPair.Value);

        // Simulate the catch block: remove the poisoned entry
        cache.TryRemove(cacheKey, out _);

        // Act 2 — second attempt: fresh GetOrAdd + .Value succeeds
        var entry2 = cache.GetOrAdd(cacheKey, _ => CreateEntry());
        var result = entry2.LazyPair.Value;

        // Assert
        Assert.NotNull(result);
        Assert.NotNull(result.Pair);
        Assert.Equal(2, factoryCallCount);

        // Cleanup
        result.Dispose();
    }
}
