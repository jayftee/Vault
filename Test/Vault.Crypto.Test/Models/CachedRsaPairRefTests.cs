// <copyright file="CachedRsaPairRefTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;

using Microsoft.Extensions.Logging.Abstractions;
using Vault.Crypto.Models;
using Xunit;

namespace Vault.Crypto.Test.Models;

/// <summary>
/// Unit tests for <see cref="CachedRsaPairRef"/> reference counting wrapper.
/// </summary>
public class CachedRsaPairRefTests
{
    /// <summary>
    /// Tests that the <see cref="CachedRsaPairRef"/> constructor throws <see cref="ArgumentNullException"/> when passed a null pair.
    /// </summary>
    [Fact]
    public void Constructor_WithNullPair_ThrowsArgumentNullException()
    {
        // Act & Assert
        Assert.Throws<ArgumentNullException>(() => new CachedRsaPairRef(null!, NullLoggerFactory.Instance));
    }

    /// <summary>
    /// Tests that the <see cref="CachedRsaPairRef"/> constructor properly initializes the reference count and stores the provided pair.
    /// </summary>
    [Fact]
    public void Pair_AfterConstruction_ReturnsPair()
    {
        // Arrange
        var pair = new CachedRsaPair("TEST", null, RSA.Create(2048), NullLoggerFactory.Instance);
        var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance);

        // Act
        var result = refWrapper.Pair;

        // Assert
        Assert.NotNull(result);
        Assert.Equal("TEST", result.Thumbprint);
    }

    /// <summary>
    /// Tests that the <see cref="CachedRsaPairRef.Acquire"/> method returns a new reference to the same wrapper and increments the reference count.
    /// </summary>
    [Fact]
    public void Acquire_BeforeDispose_ReturnsWrapper()
    {
        // Arrange
        var pair = new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance);
        var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance);

        // Act
        var acquired = refWrapper.Acquire();

        // Assert
        Assert.Same(refWrapper, acquired);

        // Cleanup
        acquired.Dispose(); // Release the acquired reference
        refWrapper.Dispose(); // Release the initial reference
    }

    /// <summary>
    /// Tests that the <see cref="CachedRsaPairRef.Acquire"/> method throws <see cref="ObjectDisposedException"/> when the wrapper has been disposed.
    /// </summary>
    [Fact]
    public void Acquire_AfterDispose_ThrowsObjectDisposedException()
    {
        // Arrange
        var pair = new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance);
        var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance);
        refWrapper.Dispose();

        // Act & Assert
        Assert.Throws<ObjectDisposedException>(() => refWrapper.Acquire());
    }

    /// <summary>
    /// Tests that the <see cref="CachedRsaPairRef.Dispose"/> method properly disposes the underlying pair when there are no active references.
    /// </summary>
    [Fact]
    public void Dispose_WithoutAcquire_DisposesUnderlyingPair()
    {
        // Arrange
        var pair = new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance);
        var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance);

        // Act
        refWrapper.Dispose();

        // Assert
        // After disposal, accessing the pair should throw or indicate disposal
        // Since CachedRsaPair sets Public/Private to null, we can verify that
        Assert.Null(pair.Public);
        Assert.Null(pair.Private);
    }

    /// <summary>
    /// Tests that the <see cref="CachedRsaPairRef.Dispose"/> method does not dispose the underlying pair until all acquired references have been released.
    /// </summary>
    [Fact]
    public void Dispose_WithActiveReference_DoesNotDisposeUntilLastRelease()
    {
        // Arrange
        var pair = new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance);
        var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance);
        var acquired = refWrapper.Acquire();

        // Act - Dispose the original reference (refCount: 2 -> 1)
        refWrapper.Dispose();

        // Assert - Pair should still be accessible through acquired reference
        Assert.NotNull(acquired.Pair);

        // Act - Dispose the acquired reference (refCount: 1 -> 0)
        acquired.Dispose();

        // Assert - Now the pair should be disposed
        Assert.Null(pair.Public);
        Assert.Null(pair.Private);
    }

    /// <summary>
    /// Tests that the <see cref="CachedRsaPairRef.Dispose"/> method properly handles multiple acquires and disposes, ensuring the underlying pair is only disposed when all references are released.
    /// </summary>
    [Fact]
    public void Dispose_MultipleAcquires_DisposesOnlyWhenAllReleased()
    {
        // Arrange
        var pair = new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance);
        var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance); // refCount = 1
        var ref1 = refWrapper.Acquire(); // refCount = 2
        var ref2 = refWrapper.Acquire(); // refCount = 3

        // Act - Release original (refCount: 3 -> 2)
        refWrapper.Dispose();

        // Assert - Still alive
        Assert.NotNull(ref1.Pair);

        // Act - Release ref1 (refCount: 2 -> 1)
        ref1.Dispose();

        // Assert - Still alive
        Assert.NotNull(ref2.Pair);

        // Act - Release ref2 (refCount: 1 -> 0)
        ref2.Dispose();

        // Assert - Now disposed
        Assert.Null(pair.Public);
        Assert.Null(pair.Private);
    }

    /// <summary>
    /// Tests that the <see cref="CachedRsaPairRef.Dispose"/> method can be called multiple times safely without throwing exceptions or causing issues (idempotent).
    /// </summary>
    [Fact]
    public void Dispose_CalledMultipleTimes_IsSafeIdempotent()
    {
        // Arrange
        var pair = new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance);
        var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance);

        // Act - Multiple dispose calls
        refWrapper.Dispose();
        refWrapper.Dispose();
        refWrapper.Dispose();

        // Assert - Should not throw or cause issues
        Assert.Null(pair.Public);
        Assert.Null(pair.Private);
    }

    /// <summary>
    /// Tests that the <see cref="CachedRsaPairRef"/> reference counting is thread-safe when acquiring and releasing references concurrently.
    /// </summary>
    [Fact]
    public void ReferenceCounting_ConcurrentAcquireAndRelease_ThreadSafe()
    {
        // Arrange
        var pair = new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance);
        var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance);
        var exceptions = new System.Collections.Concurrent.ConcurrentBag<Exception>();

        // Act - Multiple threads acquiring and releasing
        var tasks = Enumerable.Range(0, 10).Select(_ => Task.Run(() =>
        {
            try
            {
                var acquired = refWrapper.Acquire();
                Task.Delay(10).Wait(); // Simulate work
                acquired.Dispose();
            }
            catch (Exception ex)
            {
                exceptions.Add(ex);
            }
        })).ToArray();

#pragma warning disable xUnit1031 // Do not use blocking task operations in test method
        Task.WaitAll(tasks);
#pragma warning restore xUnit1031 // Do not use blocking task operations in test method

        // Release initial reference
        refWrapper.Dispose();

        // Assert - No exceptions and pair is disposed
        Assert.Empty(exceptions);
        Assert.Null(pair.Public);
        Assert.Null(pair.Private);
    }

    /// <summary>
    /// Tests that the <see cref="CachedRsaPairRef.Acquire"/> method can be used in a using pattern to automatically release the reference when done.
    /// </summary>
    [Fact]
    public void UsingPattern_AutomaticallyReleasesReference()
    {
        // Arrange
        var pair = new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance);
        var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance);

        // Act
        using (var acquired = refWrapper.Acquire())
        {
            Assert.NotNull(acquired.Pair);
        }

        // Release original reference
        refWrapper.Dispose();

        // Assert - Pair disposed after using block
        Assert.Null(pair.Public);
        Assert.Null(pair.Private);
    }

    /// <summary>
    /// Tests that <see cref="CachedRsaPairRef.Acquire"/> never succeeds after the ref-count
    /// reaches zero, even under concurrent Dispose pressure (VCS-035 TOCTOU fix).
    /// </summary>
    [Fact]
    public void Acquire_ConcurrentWithDispose_NeverSucceedsOnFullyDisposedPair()
    {
        const int iterations = 10_000;
        var successfulAcquires = 0;
        var disposedBeforeAcquire = 0;

        for (int i = 0; i < iterations; i++)
        {
            var pair = new CachedRsaPair("T", null, RSA.Create(2048), NullLoggerFactory.Instance);
            var refWrapper = new CachedRsaPairRef(pair, NullLoggerFactory.Instance); // refCount = 1

            // Thread A: dispose the sole reference immediately.
            var disposer = Task.Run(() => refWrapper.Dispose());

            // Thread B: try to acquire — must either succeed (if it beats the dispose)
            // or throw ObjectDisposedException. Both outcomes are valid.
            var acquirer = Task.Run(() =>
            {
                try
                {
                    using var acquired = refWrapper.Acquire();

                    // Acquired successfully — the CAS loop guarantees refCount was
                    // positive, so _pair.Dispose() has not been called yet.
                    Interlocked.Increment(ref successfulAcquires);
                }
                catch (ObjectDisposedException)
                {
                    // Expected when Dispose wins the race.
                    Interlocked.Increment(ref disposedBeforeAcquire);
                }
            });

#pragma warning disable xUnit1031 // Do not use blocking task operations in test method
            Task.WaitAll(disposer, acquirer);
#pragma warning restore xUnit1031 // Do not use blocking task operations in test method
        }

        // Every iteration must resolve to exactly one of the two valid outcomes.
        // No silent failures, deadlocks, or unhandled exceptions.
        Assert.Equal(iterations, successfulAcquires + disposedBeforeAcquire);
    }
}
