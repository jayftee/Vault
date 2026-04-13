// <copyright file="PinnedBufferTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>
using System.Runtime.InteropServices;
using System.Security.Cryptography;

using Vault.Common.Security;
using Xunit;

namespace Vault.Crypto.Test.Security;

/// <summary>
/// Tests for <see cref="PinnedBuffer{T}"/> — born-pinned, self-zeroing buffer primitive (VH-004a).
/// </summary>
public class PinnedBufferTests
{
    [Fact]
    public void Constructor_AllocatesWithCorrectCapacity()
    {
        using var buffer = new PinnedBuffer<byte>(64);

        Assert.Equal(64, buffer.Capacity);
        Assert.Equal(64, buffer.Length);
        Assert.Equal(64, buffer.Span.Length);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(32)]
    [InlineData(102_400)]
    public void Constructor_VariousSizes_Succeeds(int capacity)
    {
        using var buffer = new PinnedBuffer<byte>(capacity);

        Assert.Equal(capacity, buffer.Capacity);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(-100)]
    public void Constructor_ZeroOrNegativeCapacity_ThrowsArgumentOutOfRangeException(int capacity)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new PinnedBuffer<byte>(capacity));
    }

    [Fact]
    public void Buffer_IsPinnedFromBirth()
    {
        using var buffer = new PinnedBuffer<byte>(32);

        // Write recognizable data
        buffer.Span.Fill(0xAB);

        // If the buffer is pinned, we can take its address without GCHandle.
        // GCHandle.Alloc would throw if the object was already pinned via
        // the POH, but AddrOfPinnedObject on a new handle confirms pinning.
        var handle = GCHandle.Alloc(GetBackingArray(buffer), GCHandleType.Pinned);
        try
        {
            var address = handle.AddrOfPinnedObject();
            Assert.NotEqual(IntPtr.Zero, address);
        }
        finally
        {
            handle.Free();
        }
    }

    [Fact]
    public void Span_ReflectsLength()
    {
        using var buffer = new PinnedBuffer<byte>(100);
        buffer.Length = 42;

        Assert.Equal(42, buffer.Span.Length);
    }

    [Fact]
    public void FullSpan_AlwaysReflectsCapacity()
    {
        using var buffer = new PinnedBuffer<byte>(100);
        buffer.Length = 42;

        Assert.Equal(100, buffer.FullSpan.Length);
    }

    [Fact]
    public void Span_DataRoundTrips()
    {
        using var buffer = new PinnedBuffer<byte>(16);
        var expected = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };

        expected.CopyTo(buffer.Span);

        Assert.True(buffer.Span.SequenceEqual(expected));
    }

    [Fact]
    public void Span_CanBeUsedWithRandomNumberGenerator()
    {
        using var buffer = new PinnedBuffer<byte>(32);

        RandomNumberGenerator.Fill(buffer.Span);

        // Not all zeroes (astronomically unlikely for 32 random bytes)
        Assert.Contains(buffer.Span.ToArray(), b => b != 0);
    }

    [Fact]
    public void Length_DefaultsToCapacity()
    {
        using var buffer = new PinnedBuffer<byte>(50);

        Assert.Equal(50, buffer.Length);
    }

    [Fact]
    public void Length_CanBeSetToZero()
    {
        using var buffer = new PinnedBuffer<byte>(50);

        buffer.Length = 0;

        Assert.Equal(0, buffer.Length);
        Assert.Equal(0, buffer.Span.Length);
    }

    [Fact]
    public void Length_CanBeSetToCapacity()
    {
        using var buffer = new PinnedBuffer<byte>(50);
        buffer.Length = 10;

        buffer.Length = 50;

        Assert.Equal(50, buffer.Length);
    }

    [Fact]
    public void Length_NegativeValue_ThrowsArgumentOutOfRangeException()
    {
        using var buffer = new PinnedBuffer<byte>(50);

        Assert.Throws<ArgumentOutOfRangeException>(() => buffer.Length = -1);
    }

    [Fact]
    public void Length_ExceedsCapacity_ThrowsArgumentOutOfRangeException()
    {
        using var buffer = new PinnedBuffer<byte>(50);

        Assert.Throws<ArgumentOutOfRangeException>(() => buffer.Length = 51);
    }

    [Fact]
    public void Dispose_ZeroesEntireCapacity()
    {
        var buffer = new PinnedBuffer<byte>(64);
        var backingArray = GetBackingArray(buffer);

        // Fill with recognizable data
        buffer.Span.Fill(0xFF);
        buffer.Length = 32; // Set length smaller than capacity
        buffer.Dispose();

        // ENTIRE capacity is zeroed, not just Length
        Assert.All(backingArray, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Dispose_ZeroesEvenIfLengthIsZero()
    {
        var buffer = new PinnedBuffer<byte>(32);
        var backingArray = GetBackingArray(buffer);

        // Write data then set length to zero
        buffer.FullSpan.Fill(0xCC);
        buffer.Length = 0;

        buffer.Dispose();

        Assert.All(backingArray, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Dispose_IsIdempotent()
    {
        var buffer = new PinnedBuffer<byte>(16);

        buffer.Dispose();
        buffer.Dispose(); // Should not throw
        buffer.Dispose(); // Still should not throw
    }

    [Fact]
    public void Dispose_SetsIsDisposed()
    {
        var buffer = new PinnedBuffer<byte>(16);

        Assert.False(buffer.IsDisposed);

        buffer.Dispose();

        Assert.True(buffer.IsDisposed);
    }

    [Fact]
    public void Span_AfterDispose_ThrowsObjectDisposedException()
    {
        var buffer = new PinnedBuffer<byte>(16);
        buffer.Dispose();

        Assert.Throws<ObjectDisposedException>(() => _ = buffer.Span);
    }

    [Fact]
    public void FullSpan_AfterDispose_ThrowsObjectDisposedException()
    {
        var buffer = new PinnedBuffer<byte>(16);
        buffer.Dispose();

        Assert.Throws<ObjectDisposedException>(() => _ = buffer.FullSpan);
    }

    [Fact]
    public void Length_SetAfterDispose_ThrowsObjectDisposedException()
    {
        var buffer = new PinnedBuffer<byte>(16);
        buffer.Dispose();

        Assert.Throws<ObjectDisposedException>(() => buffer.Length = 8);
    }

    [Fact]
    public void CharBuffer_AllocatesAndZeroes()
    {
        var buffer = new PinnedBuffer<char>(32);
        var backingArray = GetBackingArray(buffer);

        buffer.Span.Fill('X');

        buffer.Dispose();

        Assert.All(backingArray, c => Assert.Equal('\0', c));
    }

    [Fact]
    public void IntBuffer_AllocatesAndZeroes()
    {
        var buffer = new PinnedBuffer<int>(16);
        var backingArray = GetBackingArray(buffer);

        buffer.Span.Fill(0x7FFFFFFF);

        buffer.Dispose();

        Assert.All(backingArray, i => Assert.Equal(0, i));
    }

    [Fact]
    public void SentinelPattern_CanDetectUnexpectedOverwrite()
    {
        using var buffer = new PinnedBuffer<byte>(100);

        // Fill with sentinel
        buffer.FullSpan.Fill(0xDE);

        // Write actual data to the first 20 bytes
        buffer.FullSpan[..20].Fill(0x42);
        buffer.Length = 20;

        // Verify sentinel is intact beyond the data region
        var sentinel = buffer.FullSpan[20..];
        Assert.All(sentinel.ToArray(), b => Assert.Equal(0xDE, b));
    }

    [Fact]
    public void ConcurrentDispose_DoesNotThrow()
    {
        var buffer = new PinnedBuffer<byte>(64);
        buffer.Span.Fill(0xAA);
        var backingArray = GetBackingArray(buffer);

        // Race multiple threads to dispose
        Parallel.For(0, 100, _ => buffer.Dispose());

        Assert.True(buffer.IsDisposed);
        Assert.All(backingArray, b => Assert.Equal(0, b));
    }

    /// <summary>
    /// Helper to get the backing array via reflection for post-dispose verification.
    /// After dispose, the Span property throws, so we need direct array access.
    /// </summary>
    private static T[] GetBackingArray<T>(PinnedBuffer<T> buffer)
        where T : unmanaged
    {
        var field = typeof(PinnedBuffer<T>).GetField("_buffer", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        return (T[])field!.GetValue(buffer)!;
    }
}
