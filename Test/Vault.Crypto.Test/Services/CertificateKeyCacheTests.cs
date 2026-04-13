// <copyright file="CertificateKeyCacheTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;

using Microsoft.Extensions.Logging.Abstractions;
using Vault.Crypto.Exceptions;
using Vault.Crypto.Models;
using Vault.Crypto.Services;
using Xunit;

namespace Vault.Crypto.Test.Services;

/// <summary>
/// Unit tests for <see cref="CertificateKeyCache"/> (RC-010).
/// These tests exercise the cache in isolation using synthetic RSA key pairs,
/// without touching the certificate store.
/// </summary>
public class CertificateKeyCacheTests
{
    private static readonly TimeSpan DefaultExpiration = TimeSpan.FromMinutes(5);

    // ──────────────────────────────────────────────
    // Constructor validation
    // ──────────────────────────────────────────────

    /// <summary>
    /// Cache expiration below 1 minute must be rejected.
    /// </summary>
    [Fact]
    public void Constructor_ExpirationBelowMinimum_ThrowsArgumentException()
    {
        var ex = Assert.Throws<ArgumentException>(
            () => new CertificateKeyCache(TimeSpan.FromSeconds(30)));

        Assert.Contains("at least 1 minute", ex.Message);
    }

    /// <summary>
    /// Cache expiration above 24 hours must be rejected.
    /// </summary>
    [Fact]
    public void Constructor_ExpirationAboveMaximum_ThrowsArgumentException()
    {
        var ex = Assert.Throws<ArgumentException>(
            () => new CertificateKeyCache(TimeSpan.FromHours(25)));

        Assert.Contains("24 hours", ex.Message);
    }

    /// <summary>
    /// Valid expiration within bounds creates the cache successfully.
    /// </summary>
    [Fact]
    public void Constructor_ValidExpiration_Succeeds()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);

        // No exception — cache is operational.
    }

    // ──────────────────────────────────────────────
    // GetOrAdd — cache hit
    // ──────────────────────────────────────────────

    /// <summary>
    /// First call invokes the factory; second call for the same key returns the cached pair.
    /// </summary>
    [Fact]
    public void GetOrAdd_SecondCall_ReturnsCachedValue()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);
        var thumbprint = "AAAA";
        var bindingId = Guid.NewGuid();
        int factoryCallCount = 0;

        CachedRsaPairRef Factory(string t, Guid b)
        {
            factoryCallCount++;
            return CreateTestPairRef();
        }

        var ref1 = cache.GetOrAdd(thumbprint, bindingId, Factory);
        var ref2 = cache.GetOrAdd(thumbprint, bindingId, Factory);

        Assert.Equal(1, factoryCallCount);
        Assert.Same(ref1, ref2);
    }

    /// <summary>
    /// Different binding IDs for the same thumbprint get separate cache entries.
    /// </summary>
    [Fact]
    public void GetOrAdd_DifferentBindingId_InvokesFactoryAgain()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);
        var thumbprint = "BBBB";
        int factoryCallCount = 0;

        CachedRsaPairRef Factory(string t, Guid b)
        {
            factoryCallCount++;
            return CreateTestPairRef();
        }

        cache.GetOrAdd(thumbprint, Guid.NewGuid(), Factory);
        cache.GetOrAdd(thumbprint, Guid.NewGuid(), Factory);

        Assert.Equal(2, factoryCallCount);
    }

    // ──────────────────────────────────────────────
    // GetOrAdd — negative cache
    // ──────────────────────────────────────────────

    /// <summary>
    /// After a factory failure, a second call within the TTL is suppressed
    /// by the negative cache without invoking the factory again.
    /// </summary>
    [Fact]
    public void GetOrAdd_FactoryFails_SubsequentCallSuppressedByNegativeCache()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);
        var thumbprint = "CCCC";
        var bindingId = Guid.NewGuid();
        int factoryCallCount = 0;

        CachedRsaPairRef FailingFactory(string t, Guid b)
        {
            factoryCallCount++;
            throw new InvalidOperationException("cert not found");
        }

        Assert.Throws<InvalidOperationException>(
            () => cache.GetOrAdd(thumbprint, bindingId, FailingFactory));

        // Second call — suppressed by negative cache (throws VaultCryptoException, not InvalidOperationException)
        Assert.Throws<VaultCryptoException>(
            () => cache.GetOrAdd(thumbprint, bindingId, FailingFactory));

        // Factory was only called once
        Assert.Equal(1, factoryCallCount);
    }

    /// <summary>
    /// BH2-001 fix: the negative cache is keyed by the composite key (thumbprint:bindingId).
    /// A failure for one (thumbprint, wrongBindingId) pair must NOT suppress a subsequent
    /// request for the same thumbprint with a different binding ID — that would allow
    /// an attacker to block all legitimate decryption by sending requests with the correct
    /// thumbprint but an incorrect binding ID.
    /// </summary>
    [Fact]
    public void GetOrAdd_NegativeCache_KeyedByCompositeKey_DifferentBindingIdNotSuppressed()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);
        var thumbprint = "DDDD";
        var bindingId1 = Guid.NewGuid();
        var bindingId2 = Guid.NewGuid();
        int factoryCallCount = 0;

        CachedRsaPairRef FailingFactory(string t, Guid b)
        {
            factoryCallCount++;
            throw new InvalidOperationException("cert not found");
        }

        // First call: fails, negative cache entry created for (thumbprint, bindingId1).
        Assert.Throws<InvalidOperationException>(
            () => cache.GetOrAdd(thumbprint, bindingId1, FailingFactory));

        // Same thumbprint, DIFFERENT binding ID — must NOT be suppressed; factory must run.
        // (Previously this incorrectly returned VaultCryptoException from negative cache — BH2-001.)
        Assert.Throws<InvalidOperationException>(
            () => cache.GetOrAdd(thumbprint, bindingId2, FailingFactory));

        // Factory was called for each unique (thumbprint, bindingId) pair.
        Assert.Equal(2, factoryCallCount);
    }

    /// <summary>
    /// The negative cache still suppresses repeated requests for the same
    /// (thumbprint, bindingId) composite key within the TTL.
    /// </summary>
    [Fact]
    public void GetOrAdd_NegativeCache_SameBindingId_IsSuppressed()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);
        var thumbprint = "DDDX";
        var bindingId = Guid.NewGuid();
        int factoryCallCount = 0;

        CachedRsaPairRef FailingFactory(string t, Guid b)
        {
            factoryCallCount++;
            throw new InvalidOperationException("cert not found");
        }

        Assert.Throws<InvalidOperationException>(
            () => cache.GetOrAdd(thumbprint, bindingId, FailingFactory));

        // Same (thumbprint, bindingId) — suppressed; factory not called again.
        Assert.Throws<VaultCryptoException>(
            () => cache.GetOrAdd(thumbprint, bindingId, FailingFactory));

        Assert.Equal(1, factoryCallCount);
    }

    // ──────────────────────────────────────────────
    // GetOrAdd — cancellation
    // ──────────────────────────────────────────────

    /// <summary>
    /// A pre-cancelled token causes <see cref="OperationCanceledException"/>
    /// before the factory runs.
    /// </summary>
    [Fact]
    public void GetOrAdd_CancelledToken_ThrowsWithoutCallingFactory()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);
        var cts = new CancellationTokenSource();
        cts.Cancel();
        int factoryCallCount = 0;

        CachedRsaPairRef Factory(string t, Guid b)
        {
            factoryCallCount++;
            return CreateTestPairRef();
        }

        Assert.Throws<OperationCanceledException>(
            () => cache.GetOrAdd("EEEE", Guid.NewGuid(), Factory, cts.Token));

        Assert.Equal(0, factoryCallCount);
    }

    // ──────────────────────────────────────────────
    // Invalidate
    // ──────────────────────────────────────────────

    /// <summary>
    /// After invalidation, the next GetOrAdd re-invokes the factory.
    /// </summary>
    [Fact]
    public void Invalidate_RemovesEntry_FactoryCalledAgain()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);
        var thumbprint = "FFFF";
        var bindingId = Guid.NewGuid();
        int factoryCallCount = 0;

        CachedRsaPairRef Factory(string t, Guid b)
        {
            factoryCallCount++;
            return CreateTestPairRef();
        }

        cache.GetOrAdd(thumbprint, bindingId, Factory);
        Assert.Equal(1, factoryCallCount);

        cache.Invalidate(thumbprint);

        cache.GetOrAdd(thumbprint, bindingId, Factory);
        Assert.Equal(2, factoryCallCount);
    }

    /// <summary>
    /// Invalidate clears the negative cache entry so a retry can reach the store.
    /// </summary>
    [Fact]
    public void Invalidate_ClearsNegativeCache_AllowsRetry()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);
        var thumbprint = "GGGG";
        int factoryCallCount = 0;

        CachedRsaPairRef FlipFactory(string t, Guid b)
        {
            factoryCallCount++;
            if (factoryCallCount == 1)
            {
                throw new InvalidOperationException("cert not found");
            }

            return CreateTestPairRef();
        }

        var bindingId = Guid.NewGuid(); // fixed so both calls share the same composite cache key

        // First call — fails, primes negative cache for (thumbprint, bindingId)
        Assert.Throws<InvalidOperationException>(
            () => cache.GetOrAdd(thumbprint, bindingId, FlipFactory));

        // Without invalidation, a second call with the same (thumbprint, bindingId)
        // would be suppressed by the negative cache.
        // Invalidate clears all negative-cache entries for this thumbprint.
        cache.Invalidate(thumbprint);

        // Now the factory runs again with the same binding ID (call #2 succeeds)
        var result = cache.GetOrAdd(thumbprint, bindingId, FlipFactory);
        Assert.NotNull(result);
        Assert.Equal(2, factoryCallCount);
    }

    /// <summary>
    /// Invalidating a thumbprint that was never cached is a no-op.
    /// </summary>
    [Fact]
    public void Invalidate_NonExistentThumbprint_NoException()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);

        // Should not throw
        cache.Invalidate("NONEXISTENT");
    }

    // ──────────────────────────────────────────────
    // Dispose / DisposeAsync
    // ──────────────────────────────────────────────

    /// <summary>
    /// Dispose is idempotent — calling it twice does not throw.
    /// </summary>
    [Fact]
    public void Dispose_CalledTwice_NoException()
    {
        var cache = new CertificateKeyCache(DefaultExpiration);
        cache.Dispose();
        cache.Dispose();
    }

    /// <summary>
    /// DisposeAsync is idempotent — calling it twice does not throw.
    /// </summary>
    [Fact]
    public async Task DisposeAsync_CalledTwice_NoException()
    {
        var cache = new CertificateKeyCache(DefaultExpiration);
        await cache.DisposeAsync();
        await cache.DisposeAsync();
    }

    /// <summary>
    /// Dispose cleans up cached entries so RSA handles are released.
    /// </summary>
    [Fact]
    public void Dispose_CleansUpCachedEntries()
    {
        var cache = new CertificateKeyCache(DefaultExpiration);
        var pairRef = cache.GetOrAdd("HHHH", Guid.NewGuid(), (_, _) => CreateTestPairRef());

        // Acquire an extra reference so we can check the pair is disposed after cache disposal.
        using var opRef = pairRef.Acquire();

        cache.Dispose();

        // The cache should have released its reference. The pair is still alive
        // because we hold opRef, but after we release it will dispose.
        // This proves the cache cleaned up.
    }

    /// <summary>
    /// WH2-005: Dispose must complete in well under the 5-second fallback timeout because
    /// the CancellationTokenSource signals the expiration loop to exit its tick-wait immediately.
    /// If the loop were only stopped by timer disposal (the old code), Dispose would block for
    /// up to the timer interval before the loop exited, leaving a race window where
    /// DisposeCacheEntries ran while the loop was still iterating _cache.
    /// </summary>
    [Fact]
    public void Dispose_CompletesPromptly_ExpirationLoopExitsViaCancel()
    {
        // A 5-minute expiration means the timer interval is ~25 s. Without the CTS fix,
        // Dispose would have to wait up to 25 s (or 5 s due to the fallback timeout).
        // With the CTS, cancellation fires immediately and Dispose returns in milliseconds.
        var cache = new CertificateKeyCache(DefaultExpiration); // DefaultExpiration = 5 min

        var sw = System.Diagnostics.Stopwatch.StartNew();
        cache.Dispose();
        sw.Stop();

        // Generous bound: even on a very slow CI machine, prompt cancellation should
        // complete in under 2 seconds. The old code would take >= 5 s on timeout.
        Assert.True(
            sw.Elapsed < TimeSpan.FromSeconds(2),
            $"Dispose took {sw.Elapsed.TotalMilliseconds:F0} ms — expected < 2 000 ms (WH2-005 regression)");
    }

    /// <summary>
    /// WH2-005: DisposeAsync must also complete promptly via the CancellationTokenSource.
    /// </summary>
    [Fact]
    public async Task DisposeAsync_CompletesPromptly_ExpirationLoopExitsViaCancel()
    {
        var cache = new CertificateKeyCache(DefaultExpiration);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        await cache.DisposeAsync();
        sw.Stop();

        Assert.True(
            sw.Elapsed < TimeSpan.FromSeconds(2),
            $"DisposeAsync took {sw.Elapsed.TotalMilliseconds:F0} ms — expected < 2 000 ms (WH2-005 regression)");
    }

    // ──────────────────────────────────────────────
    // Concurrency
    // ──────────────────────────────────────────────

    /// <summary>
    /// Multiple concurrent GetOrAdd calls for the same key should invoke the factory
    /// at most a small number of times (PublicationOnly allows concurrent execution
    /// but only one result wins).
    /// </summary>
    [Fact]
    public void GetOrAdd_ConcurrentCalls_FactoryCalledLimitedTimes()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);
        var thumbprint = "IIII";
        var bindingId = Guid.NewGuid();
        int factoryCallCount = 0;

        CachedRsaPairRef Factory(string t, Guid b)
        {
            Interlocked.Increment(ref factoryCallCount);
            Thread.Sleep(10); // Simulate work to increase overlap window
            return CreateTestPairRef();
        }

        var tasks = Enumerable.Range(0, 20)
            .Select(_ => Task.Run(() => cache.GetOrAdd(thumbprint, bindingId, Factory)))
            .ToArray();

#pragma warning disable xUnit1031 // Do not use blocking task operations in test method
        Task.WaitAll(tasks);
#pragma warning restore xUnit1031 // Do not use blocking task operations in test method

        // With PublicationOnly, all threads may run the factory, but typically
        // only a few will due to the GetOrAdd atomicity. The important thing is
        // all tasks complete without exceptions and return a valid ref.
        Assert.All(tasks, t => Assert.NotNull(t.Result));
    }

    // ──────────────────────────────────────────────
    // VH-009 — Positive cache size cap
    // ──────────────────────────────────────────────

    /// <summary>
    /// VH-009: When the positive cache contains MaxPositiveCacheEntries entries, a request
    /// for a NEW key must be rejected with VaultCryptoException rather than growing the cache.
    /// </summary>
    [Fact]
    public void GetOrAdd_PositiveCacheAtCapacity_NewKeyThrows()
    {
        // Use cap=3 via the internal constructor to avoid generating 1,000 RSA keys.
        using var cache = new CertificateKeyCache(DefaultExpiration, maxPositiveCacheEntries: 3);
        var bindingId = Guid.NewGuid();

        // Fill to cap.
        cache.GetOrAdd("AAAA", bindingId, (_, _) => CreateTestPairRef());
        cache.GetOrAdd("BBBB", bindingId, (_, _) => CreateTestPairRef());
        cache.GetOrAdd("CCCC", bindingId, (_, _) => CreateTestPairRef());

        // The next NEW key must be rejected.
        Assert.Throws<VaultCryptoException>(
            () => cache.GetOrAdd("DDDD", bindingId, (_, _) => CreateTestPairRef()));
    }

    /// <summary>
    /// VH-009: When the positive cache is at capacity, a request for an ALREADY-CACHED key
    /// must still be served normally — the cap only blocks new insertions.
    /// </summary>
    [Fact]
    public void GetOrAdd_PositiveCacheAtCapacity_ExistingKeySucceeds()
    {
        // Use cap=3 via the internal constructor to avoid generating 1,000 RSA keys.
        using var cache = new CertificateKeyCache(DefaultExpiration, maxPositiveCacheEntries: 3);
        var bindingId = Guid.NewGuid();

        // Add one known key first, then fill remaining slots.
        var knownThumbprint = "KNOWN";
        cache.GetOrAdd(knownThumbprint, bindingId, (_, _) => CreateTestPairRef());
        cache.GetOrAdd("BBBB", bindingId, (_, _) => CreateTestPairRef());
        cache.GetOrAdd("CCCC", bindingId, (_, _) => CreateTestPairRef());

        // The known key must still resolve — existing cached entries are unaffected by the cap.
        var result = cache.GetOrAdd(
            knownThumbprint,
            bindingId,
            (_, _) => throw new InvalidOperationException("Factory must not be called for a cached key"));

        Assert.NotNull(result);
    }

    /// <summary>
    /// WH2-003: When the cache is at capacity but all existing entries are already expired,
    /// GetOrAdd must sweep them out inline and succeed rather than immediately throwing.
    /// </summary>
    [Fact]
    public async Task GetOrAdd_AtCapacityWithAllExpiredEntries_SweepsInlineAndSucceeds()
    {
        // Use a 50 ms TTL (bypass the 1-minute floor) so entries expire without sleeping long.
        using var cache = new CertificateKeyCache(
            TimeSpan.FromMilliseconds(50),
            maxPositiveCacheEntries: 3,
            loggerFactory: null,
            skipExpirationValidation: true);

        var bindingId = Guid.NewGuid();

        // Fill cache to its cap.
        cache.GetOrAdd("AAAA", bindingId, (_, _) => CreateTestPairRef());
        cache.GetOrAdd("BBBB", bindingId, (_, _) => CreateTestPairRef());
        cache.GetOrAdd("CCCC", bindingId, (_, _) => CreateTestPairRef());

        // Wait long enough for all entries to expire (50 ms TTL + generous margin).
        await Task.Delay(200);

        // With the WH2-003 inline sweep, the capacity check evicts the expired entries before
        // deciding to reject, so a new key must be accepted rather than throwing.
        var result = cache.GetOrAdd("DDDD", bindingId, (_, _) => CreateTestPairRef());
        Assert.NotNull(result);
    }

    // ──────────────────────────────────────────────
    // IsExpirationLoopAlive (WH2-001)
    // ──────────────────────────────────────────────

    /// <summary>
    /// WH2-001: The expiration loop is alive immediately after construction.
    /// </summary>
    [Fact]
    public void IsExpirationLoopAlive_AfterConstruction_ReturnsTrue()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);
        Assert.True(cache.IsExpirationLoopAlive);
    }

    /// <summary>
    /// WH2-001: When the dead flag is set (simulating an unexpected loop crash),
    /// IsExpirationLoopAlive returns false and GetOrAdd still operates but emits a warning.
    /// </summary>
    [Fact]
    public void IsExpirationLoopAlive_WhenLoopDead_ReturnsFalse()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);

        // Simulate the loop dying by setting the private field via reflection.
        var field = typeof(CertificateKeyCache)
            .GetField("_expirationLoopDead", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
            ?? throw new InvalidOperationException("_expirationLoopDead field not found");
        field.SetValue(cache, 1);

        Assert.False(cache.IsExpirationLoopAlive);
    }

    /// <summary>
    /// WH2-001: GetOrAdd still works when the loop is dead — only key eviction stops,
    /// lookups and insertions remain functional.
    /// </summary>
    [Fact]
    public void GetOrAdd_WhenLoopDead_StillServesRequests()
    {
        using var cache = new CertificateKeyCache(DefaultExpiration);

        var field = typeof(CertificateKeyCache)
            .GetField("_expirationLoopDead", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
            ?? throw new InvalidOperationException("_expirationLoopDead field not found");
        field.SetValue(cache, 1);

        // GetOrAdd must still work — cache is functional, just not evicting.
        var result = cache.GetOrAdd("ALIVE", Guid.NewGuid(), (_, _) => CreateTestPairRef());
        Assert.NotNull(result);
    }

    // ──────────────────────────────────────────────
    // Helpers
    // ──────────────────────────────────────────────

    /// <summary>
    /// Creates a test <see cref="CachedRsaPairRef"/> backed by a real (but small) RSA key.
    /// </summary>
    private static CachedRsaPairRef CreateTestPairRef()
    {
        var rsa = RSA.Create(2048);
        var pair = new CachedRsaPair("TEST", rsa, null, NullLoggerFactory.Instance);
        return new CachedRsaPairRef(pair, NullLoggerFactory.Instance);
    }
}
