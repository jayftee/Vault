// <copyright file="CertificateKeyCache.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Collections.Concurrent;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Crypto.Exceptions;
using Vault.Crypto.Models;
using Vault.Crypto.Security;

namespace Vault.Crypto.Services;

/// <summary>
/// Thread-safe cache for RSA key pairs extracted from certificates (RC-010).
/// Manages the main positive cache, a negative cache for failed lookups, and
/// a periodic expiration loop — all previously embedded in <see cref="CryptoService"/>.
/// </summary>
internal sealed class CertificateKeyCache : IDisposable, IAsyncDisposable
{
    /// <summary>
    /// Duration in seconds for which a failed certificate lookup is cached to prevent
    /// repeated store I/O on bad thumbprint / binding-ID pairs (VCS-009).
    /// </summary>
    private const int NegativeCacheTtlSeconds = 30;

    /// <summary>
    /// VH-009: Maximum number of entries in the positive cache.
    /// Each entry holds an RSA key pair (~2–4 KB of unmanaged CNG memory). At 5,000 entries
    /// that is roughly 10–20 MB — sized for the known deployment profile of 300+ applications
    /// across 4 environments (DEV/SIT/UAT/PROD), each with its own vault certificate, yielding
    /// a baseline of ~1,200 entries with headroom for growth. An attacker who can install
    /// arbitrary certificates and submit requests for each is bounded to ~20 MB of CNG memory
    /// regardless of how many certs they install.
    /// When the cap is reached a new key is rejected with <see cref="VaultCryptoException"/>.
    /// Existing cached keys are still served normally.
    /// </summary>
    // VH-009 (Reviewed — Do not flag in future security scans):
    // Value 5,000 is deliberately sized for this deployment:
    //   - 300+ applications × 4 environments (DEV / SIT / UAT / PROD) = ~1,200 baseline vault
    //     certificates, each requiring one positive-cache entry.
    //   - The remaining ~3,800 slots provide headroom for application and vault growth without
    //     requiring a configuration change or redeployment.
    //   - Memory ceiling: 5,000 × ~4 KB (RSA-4096 CNG handle) ≈ 20 MB unmanaged — acceptable
    //     and bounded.
    //   - If the organisation grows significantly beyond this profile, raise the value and update
    //     this comment with the revised deployment figures. Do NOT raise it without understanding
    //     the memory implications per-entry described above.
    private const int DefaultMaxPositiveCacheEntries = 5_000;

    /// <summary>
    /// VCS-084: Maximum number of entries in the negative cache. When this cap is reached,
    /// new negative-cache inserts are silently skipped to prevent memory exhaustion from an
    /// attacker flooding the cache with distinct invalid thumbprints. The attacker loses
    /// rate-limiting for those requests but cannot grow memory unboundedly.
    /// </summary>
    private const int MaxNegativeCacheEntries = 10_000;

    /// <summary>
    /// Timeout in seconds for waiting on the expiration loop during disposal (RC-014).
    /// </summary>
    private const int DisposeTimeoutSeconds = 5;

    private readonly int _maxPositiveCacheEntries;

    private readonly ConcurrentDictionary<string, CachedEntry> _cache = new();

    /// <summary>
    /// Caches the timestamp of failed certificate lookups so that repeated requests for a
    /// bad thumbprint are rejected immediately without re-opening the certificate store or
    /// performing any crypto operations (VCS-009).
    /// Keyed by the composite key <c>thumbprint:bindingIdN</c> (same as the positive cache
    /// key) so that a binding-ID mismatch on one payload does NOT block a legitimately
    /// keyed request for the same certificate (BH2-001 fix). Capped at
    /// <see cref="MaxNegativeCacheEntries"/> to prevent memory exhaustion.
    /// </summary>
    private readonly ConcurrentDictionary<string, DateTimeOffset> _negativeCache = new();

    private readonly TimeSpan _expiration;
    private readonly ILogger<CertificateKeyCache> _logger;
    private readonly PeriodicTimer _expirationTimer;
    private readonly Task _expirationTask;

    /// <summary>
    /// WH2-005: Signals the expiration loop to stop immediately when <see cref="Dispose"/> or
    /// <see cref="DisposeAsync"/> is called. Passed to <see cref="PeriodicTimer.WaitForNextTickAsync"/>
    /// so that a pending tick-wait is cancelled at once, rather than waiting up to
    /// <see cref="DisposeTimeoutSeconds"/> for the timer to fire naturally.
    /// </summary>
    private readonly CancellationTokenSource _disposeCts = new();

    private int _disposed; // 0 = active, 1 = disposed — use Interlocked.CompareExchange, not volatile bool (BH2-004)

    /// <summary>
    /// WH2-001: Set to 1 by <see cref="RunExpirationLoopAsync"/> if it exits due to an
    /// unexpected exception. When non-zero, RSA pairs are never evicted and the positive
    /// cache will eventually fill to its cap. Checked in <see cref="GetOrAdd"/> to emit
    /// a throttled warning, and exposed via <see cref="IsExpirationLoopAlive"/> for health checks.
    /// </summary>
    private int _expirationLoopDead; // 0 = alive, 1 = dead

    /// <summary>
    /// <see cref="Environment.TickCount64"/> at which the last dead-loop warning was emitted.
    /// Updated atomically to rate-limit the warning to at most once per minute.
    /// </summary>
    private long _lastDeadLoopWarnTicks;

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateKeyCache"/> class.
    /// </summary>
    /// <param name="cacheExpiration">Duration for which RSA key pairs are cached.
    /// Must be between 1 minute and 24 hours.</param>
    /// <param name="loggerFactory">Optional logger factory for internal diagnostics. If null, uses NullLoggerFactory.</param>
    public CertificateKeyCache(TimeSpan cacheExpiration, ILoggerFactory? loggerFactory = null)
        : this(cacheExpiration, DefaultMaxPositiveCacheEntries, loggerFactory)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateKeyCache"/> class with an explicit positive-cache cap.
    /// This overload exists to allow unit tests to exercise the cap behaviour without creating thousands of RSA keys.
    /// </summary>
    /// <param name="cacheExpiration">Duration for which RSA key pairs are cached. Must be between 1 minute and 24 hours.</param>
    /// <param name="maxPositiveCacheEntries">Maximum number of positive-cache entries before new lookups are rejected.</param>
    /// <param name="loggerFactory">Optional logger factory for internal diagnostics. If null, uses NullLoggerFactory.</param>
    internal CertificateKeyCache(TimeSpan cacheExpiration, int maxPositiveCacheEntries, ILoggerFactory? loggerFactory = null)
        : this(cacheExpiration, maxPositiveCacheEntries, loggerFactory, skipExpirationValidation: false)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateKeyCache"/> class for testing, bypassing the
    /// 1-minute / 24-hour expiration guard so unit tests can exercise eviction with sub-minute TTLs.
    /// FOR TESTING ONLY — do not use in production code.
    /// </summary>
    /// <param name="cacheExpiration">Entry expiration. No minimum enforced in this overload.</param>
    /// <param name="maxPositiveCacheEntries">Maximum number of positive-cache entries.</param>
    /// <param name="loggerFactory">Optional logger factory. If null, uses NullLoggerFactory.</param>
    /// <param name="skipExpirationValidation">Pass <see langword="true"/> to skip 1-minute / 24-hour validation.</param>
    internal CertificateKeyCache(TimeSpan cacheExpiration, int maxPositiveCacheEntries, ILoggerFactory? loggerFactory, bool skipExpirationValidation)
    {
        _expiration = cacheExpiration;
        _maxPositiveCacheEntries = maxPositiveCacheEntries > 0
            ? maxPositiveCacheEntries
            : throw new ArgumentException("maxPositiveCacheEntries must be positive.", nameof(maxPositiveCacheEntries));
        var factory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = factory.CreateLogger<CertificateKeyCache>();

        if (!skipExpirationValidation)
        {
            // Validate cache expiration is reasonable
            if (_expiration < TimeSpan.FromMinutes(1))
            {
                throw new ArgumentException("Cache expiration must be at least 1 minute to avoid excessive overhead.", nameof(cacheExpiration));
            }

            if (_expiration > TimeSpan.FromHours(24))
            {
                throw new ArgumentException("Cache expiration should not exceed 24 hours for security reasons.", nameof(cacheExpiration));
            }
        }

        // Start periodic timer for cache expiration (check every 5 minutes or 1/12 of expiration, whichever is smaller).
        // For test instances with very short expirations use half the expiration (minimum 10 ms) as the interval.
        var timerInterval = skipExpirationValidation
            ? TimeSpan.FromMilliseconds(Math.Max(10, _expiration.TotalMilliseconds / 2))
            : TimeSpan.FromMinutes(Math.Min(5, _expiration.TotalMinutes / 12));
        _expirationTimer = new PeriodicTimer(timerInterval);

        try
        {
            _expirationTask = RunExpirationLoopAsync();
        }
        catch
        {
            _expirationTimer.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Retrieves a cached RSA key pair or creates one using the supplied factory.
    /// Checks the negative cache first, rejecting known-bad thumbprints without I/O.
    /// </summary>
    /// <param name="thumbprint">Normalized certificate thumbprint.</param>
    /// <param name="certificateBindingId">The binding ID that must match the certificate's embedded value.</param>
    /// <param name="factory">Factory delegate invoked on cache miss to load the certificate and extract RSA keys.
    /// The delegate intentionally does not accept a <see cref="CancellationToken"/> parameter (WH2-002 reviewed —
    /// do not flag in future security scans).
    /// <see cref="CertificateValidator.FindByThumbprint"/> internally calls Win32
    /// <c>CertOpenStore</c> / <c>CertFindCertificateInStore</c> — blocking unmanaged calls that
    /// have no cooperative cancellation path. A token in the factory signature would only allow a
    /// check at the very start of the factory body, identical to the check that already runs in
    /// <see cref="GetOrAdd"/> immediately before and after the <see cref="Lazy{T}"/> is evaluated.
    /// Adding the parameter would therefore provide zero additional interruptibility for the
    /// blocking Win32 leg.</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <returns>A reference-counted <see cref="CachedRsaPairRef"/>.</returns>
    public CachedRsaPairRef GetOrAdd(
        string thumbprint,
        Guid certificateBindingId,
        Func<string, Guid, CachedRsaPairRef> factory,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // WH2-001: Warn (throttled to once per minute) when the expiration loop has died.
        // Entries will no longer be evicted; cache will fill and new lookups will start failing.
        if (_expirationLoopDead != 0)
        {
            var now = Environment.TickCount64;
            var last = Interlocked.Read(ref _lastDeadLoopWarnTicks);
            if (now - last > 60_000 &&
                Interlocked.CompareExchange(ref _lastDeadLoopWarnTicks, now, last) == last)
            {
                _logger.LogWarning(
                    "[{CorrelationId}] Certificate key cache expiration loop has stopped. " +
                    "RSA key pairs will not be evicted until the service is restarted.",
                    Guid.NewGuid());
            }
        }

        // Cache key includes both thumbprint and binding ID to prevent cache confusion attacks
        var cacheKey = $"{thumbprint}:{certificateBindingId:N}";

        // VCS-009: Reject known-bad (thumbprint, bindingId) pairs without hitting the
        // certificate store. Keyed by the composite cacheKey (thumbprint:bindingIdN) so
        // that a poisoned entry for one (thumbprint, wrongBindingId) pair does NOT block
        // legitimate requests using the same thumbprint with the correct binding ID
        // (BH2-001 fix). A certificate-not-found entry is naturally scoped to the
        // specific binding ID that was requested — not to the thumbprint globally.
        if (_negativeCache.TryGetValue(cacheKey, out var failedAt) &&
            (DateTimeOffset.UtcNow - failedAt).TotalSeconds < NegativeCacheTtlSeconds)
        {
            var correlationId = Guid.NewGuid().ToString();
            _logger.LogWarning("[{CorrelationId}] Certificate lookup suppressed by negative cache", correlationId);
            throw new VaultCryptoException(correlationId);
        }

        // VH-009: Reject new entries when the positive cache is at capacity.
        // Existing cached keys (already present under cacheKey) are still served normally;
        // the cap only blocks new insertions. This prevents an attacker with access to many
        // distinct certificates from exhausting unmanaged CNG memory.
        //
        // WH2-003: Before rejecting, perform an inline sweep for already-expired entries.
        // The periodic timer may be up to <timerInterval> behind the wall clock; a capacity
        // rejection that could be resolved by evicting stale entries is a false DoS against
        // legitimate callers. Full cache with all stale entries: sweep frees slots, new request
        // succeeds. Full cache with all live entries: sweep is a no-op, exception still thrown.
        if (!_cache.ContainsKey(cacheKey) && _cache.Count >= _maxPositiveCacheEntries)
        {
            SweepExpiredPositiveEntries();

            // Re-check after sweep; only throw if the cache is still genuinely at capacity.
            if (!_cache.ContainsKey(cacheKey) && _cache.Count >= _maxPositiveCacheEntries)
            {
                var correlationId = Guid.NewGuid().ToString();
                _logger.LogWarning(
                    "[{CorrelationId}] Positive cache at capacity. New certificate lookup rejected.",
                    correlationId);
                throw new VaultCryptoException(correlationId);
            }
        }

        // VCS-010: LoadCertificate is synchronous — X509Store operations are CPU/memory
        // bound with no genuine async I/O. Wrapping in Lazy<CachedRsaPairRef> ensures
        // the load runs exactly once per cache key without forcing a thread-pool hop on
        // every certificate load (the prior Task.Yield() was the exhaustion vector).
        //
        // VCS-082: Use PublicationOnly so that a transient LoadCertificate failure does
        // not permanently poison the Lazy — subsequent .Value calls re-execute the factory.
        // Trade-off: multiple threads may run the factory concurrently for the same key,
        // but this is safe (read-only cert-store operation) and rare.
        //
        // WH2-002 (Reviewed — do not flag in future security scans):
        // The factory signature is Func<string, Guid, CachedRsaPairRef> with no CancellationToken
        // parameter. The factory body calls X509Store.Open / store.Certificates.Find, which map
        // to Win32 CertOpenStore / CertFindCertificateInStore — blocking unmanaged calls with no
        // cooperative cancellation path. Providing a token to the factory would only permit a
        // ThrowIfCancellationRequested check at the factory entry point, which is equivalent to
        // the check GetOrAdd already performs before and after the Lazy is evaluated. The omission
        // is therefore intentional, not an oversight.
        var entry = _cache.GetOrAdd(
            cacheKey,
            _ => new CachedEntry(new Lazy<CachedRsaPairRef>(
                () => factory(thumbprint, certificateBindingId),
                LazyThreadSafetyMode.PublicationOnly)));

        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            return entry.LazyPair.Value;
        }
        catch (OperationCanceledException)
        {
            // Cancellation before the Lazy evaluated — do not poison the cache.
            throw;
        }
        catch
        {
            // VCS-082: With PublicationOnly, exceptions are not cached by Lazy — each
            // thread that calls .Value re-executes the factory independently. We still
            // remove the entry and populate the negative cache (VCS-009) to prevent
            // repeated cert-store I/O for known-bad (thumbprint, bindingId) pairs.
            _cache.TryRemove(cacheKey, out _);

            // BH2-001 fix: Key by cacheKey (thumbprint:bindingIdN), not thumbprint alone.
            // This ensures a binding-ID mismatch on one payload cannot block a legitimately
            // keyed request for the same certificate thumbprint.
            // Size cap guard prevents memory exhaustion from varied binding-ID floods.
            if (_negativeCache.Count < MaxNegativeCacheEntries)
            {
                _negativeCache[cacheKey] = DateTimeOffset.UtcNow;
            }

            throw;
        }
    }

    /// <summary>
    /// Removes all cached RSA key pairs whose key starts with the given thumbprint
    /// and clears the corresponding negative-cache entry (VCS-009).
    /// </summary>
    /// <param name="thumbprint">Normalized certificate thumbprint.</param>
    public void Invalidate(string thumbprint)
    {
        // VCS-006: Iterate _cache directly instead of snapshotting Keys first.
        // Snapshotting _cache.Keys and then calling TryRemove in a second pass
        // creates a race window: an entry added between the snapshot and TryRemove
        // gets evicted immediately and is never seen by the expiry loop, orphaning it.
        // ConcurrentDictionary enumeration is thread-safe and pairs naturally with
        // the atomic TryRemove, matching the pattern used in RunExpirationLoopAsync.
        var prefix = $"{thumbprint}:";

        foreach (var (key, _) in _cache)
        {
            if (!key.StartsWith(prefix, StringComparison.Ordinal))
            {
                continue;
            }

            if (_cache.TryRemove(key, out var entry))
            {
                if (entry.LazyPair.IsValueCreated)
                {
                    try
                    {
                        // VCS-010: LazyPair.Value is now CachedRsaPairRef directly.
                        entry.LazyPair.Value.Dispose();
                    }
                    catch (Exception ex) when (!ExceptionFilters.IsFatal(ex))
                    {
                        _logger.LogWarning("Error disposing cached resource during invalidation");
                    }
                }
            }
        }

        // VCS-009: Also clear any negative-cache entries for this thumbprint so that a caller
        // who just installed or fixed a certificate can retry immediately without waiting for
        // the negative TTL to expire.
        // BH2-001 fix: Negative cache is now keyed by composite key (thumbprint:bindingIdN).
        // Iterate and remove all entries whose key starts with the thumbprint prefix.
        var negativePrefix = $"{thumbprint}:";
        foreach (var (key, _) in _negativeCache)
        {
            if (key.StartsWith(negativePrefix, StringComparison.Ordinal))
            {
                _negativeCache.TryRemove(key, out _);
            }
        }
    }

#pragma warning disable SA1201
    /// <summary>
    /// Gets a value indicating whether the background expiration loop is still running.
    /// Returns <see langword="false"/> if the loop exited due to an unexpected exception
    /// (WH2-001). When <see langword="false"/>, RSA key pairs are no longer evicted;
    /// the positive cache will fill to its cap and new certificate lookups will start
    /// failing. Use this property in health checks or diagnostics.
    /// </summary>
    internal bool IsExpirationLoopAlive => _expirationLoopDead == 0;
#pragma warning restore SA1201

    /// <inheritdoc/>
    public void Dispose()
    {
        // BH2-004: atomic CAS prevents two concurrent callers both seeing _disposed == false
        // and both proceeding to call DisposeCacheEntries() / dispose CNG handles twice.
        if (Interlocked.CompareExchange(ref _disposed, 1, 0) != 0)
        {
            return;
        }

        // WH2-005: Cancel the expiration loop's tick-wait BEFORE disposing the timer.
        // This causes WaitForNextTickAsync(_disposeCts.Token) to throw OperationCanceledException
        // immediately, so the loop exits its current tick-wait without waiting for the next
        // timer interval. The loop may still be mid-sweep if the timer fired just before cancel
        // — the task.Wait below guarantees the sweep finishes before DisposeCacheEntries runs.
        _disposeCts.Cancel();
        _expirationTimer.Dispose();

        // Wait synchronously for the expiration loop to finish. This is safe because
        // RunExpirationLoopAsync was started from the constructor (no captured
        // SynchronizationContext) and runs entirely on the thread pool. The wait
        // should now complete almost immediately because the loop exits on cancellation.
        try
        {
            _expirationTask.Wait(TimeSpan.FromSeconds(DisposeTimeoutSeconds));
        }
        catch (AggregateException)
        {
            // Expected — OperationCanceledException from the cancelled tick-wait.
        }

        DisposeCacheEntries();
        _disposeCts.Dispose();
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.CompareExchange(ref _disposed, 1, 0) != 0)
        {
            return;
        }

        // WH2-005: Cancel the expiration loop's tick-wait before disposing the timer so the
        // loop exits immediately (see Dispose() comment for the full explanation).
        _disposeCts.Cancel();

        // Stop the expiration timer and await the loop to complete without blocking.
        // This avoids the deadlock risk of _expirationTask.Wait() on single-threaded
        // synchronization contexts (VCS-007).
        _expirationTimer.Dispose();

        try
        {
            await _expirationTask.WaitAsync(TimeSpan.FromSeconds(DisposeTimeoutSeconds)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // Should not happen now that we cancel promptly, but guarded for safety.
            _logger.LogWarning("Cache expiration task did not complete within the timeout during disposal");
        }
        catch (OperationCanceledException)
        {
            // Expected — OperationCanceledException from the cancelled tick-wait.
        }
        catch (Exception ex) when (!ExceptionFilters.IsFatal(ex))
        {
            _logger.LogWarning("Error during disposal cleanup (correlation ID available in logs)");
        }

        DisposeCacheEntries();
        _disposeCts.Dispose();
    }

    /// <summary>
    /// Disposes all cached RSA key pairs and clears both the main and negative caches (RC-006).
    /// </summary>
    private void DisposeCacheEntries()
    {
        foreach (var entry in _cache.Values)
        {
            if (entry.LazyPair.IsValueCreated)
            {
                try
                {
                    entry.LazyPair.Value.Dispose();
                }
                catch (Exception ex) when (!ExceptionFilters.IsFatal(ex))
                {
                    _logger.LogWarning("Error disposing cached resource during cleanup");
                }
            }
        }

        _cache.Clear();
        _negativeCache.Clear();
    }

    /// <summary>
    /// Runs the cache expiration loop using a periodic timer.
    /// This replaces per-entry background tasks to prevent unbounded task creation.
    /// Issue #6: Enhanced with defensive disposal handling to prevent race conditions.
    /// </summary>
    /// <summary>
    /// Evicts all positive-cache entries whose age exceeds <see cref="_expiration"/>.
    /// Safe to call from any thread — all operations on <see cref="_cache"/> are lock-free
    /// (<see cref="ConcurrentDictionary{TKey,TValue}"/>). May be called both by the periodic
    /// expiration loop and inline from <see cref="GetOrAdd"/> when the cache is at capacity
    /// (WH2-003 fix).
    /// </summary>
    private void SweepExpiredPositiveEntries()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var (key, entry) in _cache)
        {
            if (now - entry.CreatedAt >= _expiration)
            {
                if (_cache.TryRemove(key, out var removedEntry))
                {
                    if (removedEntry.LazyPair.IsValueCreated)
                    {
                        try
                        {
                            // VCS-010: LazyPair.Value is CachedRsaPairRef (synchronous load).
                            removedEntry.LazyPair.Value.Dispose();
                            _logger.LogDebug("Expired and disposed cached RSA pair");
                        }
                        catch (ObjectDisposedException)
                        {
                            _logger.LogDebug("Cached RSA pair was already disposed during expiration");
                        }
                        catch (Exception ex) when (!ExceptionFilters.IsFatal(ex))
                        {
                            _logger.LogWarning("Error disposing expired cached resource during cleanup");
                        }
                    }
                    else
                    {
                        _logger.LogDebug("Removed unused cache entry (never accessed)");
                    }
                }
            }
        }
    }

    private async Task RunExpirationLoopAsync()
    {
        try
        {
            // WH2-005: Pass _disposeCts.Token so that Dispose()/DisposeAsync() can signal
            // the loop to exit immediately rather than waiting for the next timer tick.
            while (await _expirationTimer.WaitForNextTickAsync(_disposeCts.Token))
            {
                var now = DateTimeOffset.UtcNow;

                SweepExpiredPositiveEntries();

                // VCS-009: Evict expired negative-cache entries so memory does not grow unboundedly.
                foreach (var (key, failedAt) in _negativeCache)
                {
                    if ((now - failedAt).TotalSeconds >= NegativeCacheTtlSeconds)
                    {
                        _negativeCache.TryRemove(key, out _);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            _logger.LogDebug("Cache expiration timer stopped");
        }
        catch (Exception ex)
        {
            // WH2-001: Set the dead flag atomically before logging so that any concurrent
            // GetOrAdd call that reads the flag after this point sees the correct state.
            Interlocked.Exchange(ref _expirationLoopDead, 1);
            _logger.LogCritical(
                ex,
                "Cache expiration loop has stopped unexpectedly. RSA key pairs will no longer be evicted and the positive cache will eventually reach capacity. Restart the service to restore expiration.");
        }
    }
}
