// <copyright file="PinnedBuffer.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;

namespace Vault.Common.Security;

/// <summary>
/// A born-pinned, self-zeroing buffer for sensitive data such as cryptographic keys,
/// plaintext, and passwords. The backing array is allocated directly on the pinned
/// object heap via <see cref="GC.AllocateArray{T}(int, bool)"/>, so it is never
/// relocated by GC compaction — eliminating the risk of unzeroed copies at abandoned
/// heap addresses (VH-004, VH-020).
/// </summary>
/// <typeparam name="T">
/// The element type. Must be an unmanaged type (e.g. <see cref="byte"/>, <see cref="char"/>).
/// </typeparam>
/// <remarks>
/// <para>
/// <b>Usage pattern:</b>
/// <code>
/// using var dek = new PinnedBuffer&lt;byte&gt;(32);
/// RandomNumberGenerator.Fill(dek.Span);
/// </code>
/// </para>
/// <para>
/// The buffer tracks both <see cref="Capacity"/> (total allocated size) and
/// <see cref="Length"/> (actual data written). On dispose the <b>entire capacity</b>
/// is zeroed, not just the first <see cref="Length"/> bytes, to eliminate any
/// residual data from partial writes or sentinel patterns.
/// </para>
/// </remarks>
public sealed class PinnedBuffer<T> : IDisposable
    where T : unmanaged
{
    private readonly T[] _buffer;
    private volatile int _disposed; // 0 = active, 1 = disposed

    /// <summary>
    /// Initializes a new instance of the <see cref="PinnedBuffer{T}"/> class with the
    /// specified capacity. The array is born-pinned — it will never be relocated by GC.
    /// </summary>
    /// <param name="capacity">The number of elements to allocate. Must be greater than zero.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when <paramref name="capacity"/> is less than or equal to zero.
    /// </exception>
    public PinnedBuffer(int capacity)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);

        _buffer = GC.AllocateArray<T>(capacity, pinned: true);
        Length = capacity;
    }

    /// <summary>
    /// Finalizes an instance of the <see cref="PinnedBuffer{T}"/> class.
    /// Ensures the buffer is zeroed even if the caller forgets to dispose.
    /// </summary>
    /// <remarks>
    /// The finalizer does not acquire any locks — it uses a lock-free
    /// <see cref="Interlocked.CompareExchange(ref int, int, int)"/> guard,
    /// following the same pattern as <see cref="SelfDestructSecret"/>.
    /// </remarks>
    ~PinnedBuffer()
    {
        DisposeCore();
    }

    /// <summary>
    /// Gets the total number of elements allocated (the born-pinned array length).
    /// On dispose the <b>entire capacity</b> is zeroed.
    /// </summary>
    public int Capacity => _buffer.Length;

    /// <summary>
    /// Gets or sets the logical length of meaningful data in the buffer.
    /// Defaults to <see cref="Capacity"/>. Callers may set this after writing
    /// partial data (e.g. AES-GCM decrypt output that is smaller than the
    /// pre-allocated max-size buffer).
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">
    /// Thrown when the value is negative or exceeds <see cref="Capacity"/>.
    /// </exception>
    /// <exception cref="ObjectDisposedException">
    /// Thrown when the buffer has been disposed.
    /// </exception>
    public int Length
    {
        get;
        set
        {
            ThrowIfDisposed();
            ArgumentOutOfRangeException.ThrowIfNegative(value);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, Capacity);

            field = value;
        }
    }

    /// <summary>
    /// Gets a <see cref="Span{T}"/> over the first <see cref="Length"/> elements of
    /// the buffer. The span is backed by pinned memory and is safe to pass to
    /// cryptographic APIs.
    /// </summary>
    /// <exception cref="ObjectDisposedException">
    /// Thrown when the buffer has been disposed.
    /// </exception>
    public Span<T> Span
    {
        get
        {
            ThrowIfDisposed();
            return _buffer.AsSpan(0, Length);
        }
    }

    /// <summary>
    /// Gets a <see cref="Span{T}"/> over the <b>entire capacity</b> of the buffer,
    /// regardless of <see cref="Length"/>. Use this when the caller needs to write
    /// data into the full buffer before setting <see cref="Length"/> to the actual
    /// amount written.
    /// </summary>
    /// <exception cref="ObjectDisposedException">
    /// Thrown when the buffer has been disposed.
    /// </exception>
    public Span<T> FullSpan
    {
        get
        {
            ThrowIfDisposed();
            return _buffer.AsSpan();
        }
    }

    /// <summary>
    /// Gets a value indicating whether this buffer has been disposed and zeroed.
    /// </summary>
    public bool IsDisposed => _disposed != 0;

    /// <summary>
    /// Zeroes the entire capacity and marks the buffer as disposed.
    /// Safe to call multiple times.
    /// </summary>
    public void Dispose()
    {
        DisposeCore();
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Lock-free cleanup that can be called from both <see cref="Dispose"/> and the finalizer.
    /// Uses <see cref="Interlocked.CompareExchange(ref int, int, int)"/> to ensure zeroing
    /// executes exactly once.
    /// </summary>
    private void DisposeCore()
    {
        if (Interlocked.CompareExchange(ref _disposed, 1, 0) != 0)
        {
            return;
        }

        // Zero the ENTIRE capacity, not just Length, to eliminate any residual data
        // from sentinel patterns, partial writes, or overallocated max-size buffers.
        CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(_buffer.AsSpan()));
    }

    private void ThrowIfDisposed()
    {
        if (_disposed != 0)
        {
            throw new ObjectDisposedException(
                nameof(PinnedBuffer<T>),
                "The pinned buffer has been disposed and its contents zeroed.");
        }
    }
}
