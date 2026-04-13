// <copyright file="CachedRsaPairRef.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Vault.Crypto.Models;

/// <summary>
/// Thread-safe reference-counted wrapper for CachedRsaPair to prevent disposal while in use.
/// Implements reference counting to ensure RSA pairs are only disposed when no operations are using them.
/// This prevents race conditions between cache expiration and active cryptographic operations.
/// </summary>
internal sealed class CachedRsaPairRef : IDisposable
{
    private readonly CachedRsaPair _pair;
    private readonly ILogger<CachedRsaPairRef> _logger;
    private int _refCount = 1; // Start with 1 reference (the cache entry itself)

    /// <summary>
    /// Initializes a new instance of the <see cref="CachedRsaPairRef"/> class.
    /// </summary>
    /// <param name="pair">The cached RSA pair to wrap.</param>
    /// <param name="loggerFactory">Logger factory for internal diagnostics.</param>
    public CachedRsaPairRef(CachedRsaPair pair, ILoggerFactory loggerFactory)
    {
        _pair = pair ?? throw new ArgumentNullException(nameof(pair));
        _logger = (loggerFactory ?? throw new ArgumentNullException(nameof(loggerFactory))).CreateLogger<CachedRsaPairRef>();
    }

    /// <summary>
    /// Gets the underlying RSA pair. Only valid while the reference is held (between Acquire and Release).
    /// </summary>
    public CachedRsaPair Pair => _pair;

    /// <summary>
    /// Acquires a reference to this wrapper, incrementing the reference count.
    /// Must be paired with a call to Dispose().
    /// </summary>
    /// <returns>This wrapper instance for fluent usage.</returns>
    /// <exception cref="ObjectDisposedException">Thrown when the wrapper has already been fully disposed.</exception>
    public CachedRsaPairRef Acquire()
    {
        // Spin until we can atomically increment from a positive value.
        // If _refCount has already reached 0 the pair is disposed; reject the acquire.
        int current;
        do
        {
            current = Volatile.Read(ref _refCount);
            if (current <= 0)
            {
                throw new ObjectDisposedException(nameof(CachedRsaPairRef), "Cannot acquire reference to disposed CachedRsaPairRef");
            }
        }
        while (Interlocked.CompareExchange(ref _refCount, current + 1, current) != current);

        return this;
    }

    /// <summary>
    /// Releases a reference to this wrapper. When the last reference is released,
    /// the underlying CachedRsaPair is disposed.
    /// </summary>
    public void Dispose()
    {
        var newRefCount = Interlocked.Decrement(ref _refCount);
        if (newRefCount == 0)
        {
            _pair.Dispose();
        }
        else if (newRefCount < 0)
        {
            // Over-released — programming error; restore count to prevent underflow.
            Interlocked.Increment(ref _refCount);
            _logger.LogWarning("CachedRsaPairRef.Dispose called more times than Acquire. This indicates a programming error (double-Dispose or unbalanced Acquire/Dispose).");
        }
    }
}
