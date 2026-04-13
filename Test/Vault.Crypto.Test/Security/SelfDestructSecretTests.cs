// <copyright file="SelfDestructSecretTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Reflection;
using System.Text;

using Vault.Common.Security;
using Xunit;

namespace Vault.Crypto.Test.Tests;

/// <summary>
/// Tests for the <see cref="SelfDestructSecret"/> class to verify Mission Impossible-style self-destruct behavior.
/// VH-004b: Constructor accepts <see cref="PinnedBuffer{T}"/> ensuring born-pinned memory semantics.
/// </summary>
public class SelfDestructSecretTests
{
    [Fact]
    public void ConsumeBytes_CallsConsumerWithCorrectBytes()
    {
        var source = "Secret message"u8.ToArray();
        var expected = source.ToArray();
        byte[]? received = null;
        using var plaintext = CreatePlaintext(source);

        plaintext.ConsumeBytes(span => received = span.ToArray());

        Assert.Equal(expected, received);
    }

    [Fact]
    public void ConsumeBytes_ZeroesBufferAfterConsumer()
    {
        using var plaintext = CreatePlaintext("Secret that self-destructs"u8.ToArray(), out var backingArray);

        plaintext.ConsumeBytes(_ => { });

        Assert.All(backingArray, b => Assert.Equal(0, b));
    }

    [Fact]
    public void ConsumeBytes_ZeroesBufferEvenIfConsumerThrows()
    {
        using var plaintext = CreatePlaintext("Secret"u8.ToArray(), out var backingArray);

        Assert.Throws<InvalidOperationException>(
            () => plaintext.ConsumeBytes(_ => throw new InvalidOperationException()));

        Assert.All(backingArray, b => Assert.Equal(0, b));
    }

    [Fact]
    public void ConsumeBytes_SecondCall_ThrowsInvalidOperationException()
    {
        using var plaintext = CreatePlaintext("One-shot message"u8.ToArray());
        plaintext.ConsumeBytes(_ => { });

        var ex = Assert.Throws<InvalidOperationException>(() => plaintext.ConsumeBytes(_ => { }));
        Assert.Contains("self-destructed", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("read once", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ConsumeBytes_AfterDispose_ThrowsObjectDisposedException()
    {
        var plaintext = CreatePlaintext("Disposed"u8.ToArray());
        plaintext.Dispose();

        Assert.Throws<ObjectDisposedException>(() => plaintext.ConsumeBytes(_ => { }));
    }

    [Fact]
    public void ConsumeBytes_NullConsumer_ThrowsArgumentNullException()
    {
        using var plaintext = CreatePlaintext("Secret"u8.ToArray());

        Assert.Throws<ArgumentNullException>(() => plaintext.ConsumeBytes(null!));
    }

    [Fact]
    public void ConsumeBytes_DecodesUtf8Correctly()
    {
        var original = "Hello 世界 🔒 Mission Impossible!";
        using var plaintext = CreatePlaintext(Encoding.UTF8.GetBytes(original));
        string? received = null;

        plaintext.ConsumeBytes(span => received = Encoding.UTF8.GetString(span));

        Assert.Equal(original, received);
    }

    [Fact]
    public void Dispose_WithoutReading_ZeroesMemory()
    {
        var plaintext = CreatePlaintext("Unread secret"u8.ToArray(), out var backingArray);

        // Verify data is non-zero before dispose.
        Assert.Contains(backingArray, b => b != 0);

        plaintext.Dispose();

        Assert.All(backingArray, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Dispose_AfterReading_DoesNotThrow()
    {
        var plaintext = CreatePlaintext("Already read"u8.ToArray());
        plaintext.ConsumeBytes(_ => { });

        plaintext.Dispose();
    }

    [Fact]
    public void Dispose_Multiple_DoesNotThrow()
    {
        var plaintext = CreatePlaintext("Test"u8.ToArray());

        plaintext.Dispose();
        plaintext.Dispose();
        plaintext.Dispose();
    }

    [Fact]
    public void Constructor_WithNull_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => new SelfDestructSecret(null!));
    }

    [Fact]
    public void Constructor_WithDisposedBuffer_ThrowsObjectDisposedException()
    {
        var buffer = new PinnedBuffer<byte>(1);
        buffer.Dispose();

        Assert.Throws<ObjectDisposedException>(() => new SelfDestructSecret(buffer));
    }

    [Fact]
    public void ConsumeBytes_WithLargeData_WorksCorrectly()
    {
        var originalText = new string('X', 100000);
        using var plaintext = CreatePlaintext(Encoding.UTF8.GetBytes(originalText), out var backingArray);
        string? received = null;

        plaintext.ConsumeBytes(span => received = Encoding.UTF8.GetString(span));

        Assert.Equal(originalText, received);
        Assert.All(backingArray, b => Assert.Equal(0, b));
    }

    [Fact]
    public void UsingStatement_AutomaticallyDisposes()
    {
        string? result = null;
        byte[] backingArray;

        using (var plaintext = CreatePlaintext("Auto dispose test"u8.ToArray(), out backingArray))
        {
            plaintext.ConsumeBytes(span => result = Encoding.UTF8.GetString(span));
        }

        Assert.Equal("Auto dispose test", result);
        Assert.All(backingArray, b => Assert.Equal(0, b));
    }

    [Fact]
    public void MemoryIsPinned_SurvivesGarbageCollection()
    {
        var plaintext = CreatePlaintext("Pinned in memory"u8.ToArray());

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        string? result = null;
        plaintext.ConsumeBytes(span => result = Encoding.UTF8.GetString(span));

        Assert.Equal("Pinned in memory", result);
    }

    [Fact]
    public void ConsumeBytes_IsThreadSafe()
    {
        var plaintext = CreatePlaintext("Thread safety test"u8.ToArray());
        string? successResult = null;
        int exceptionCount = 0;

        var tasks = Enumerable.Range(0, 10).Select(_ => Task.Run(() =>
        {
            try
            {
                plaintext.ConsumeBytes(span =>
                    Interlocked.CompareExchange(ref successResult, Encoding.UTF8.GetString(span), null));
            }
            catch (InvalidOperationException)
            {
                Interlocked.Increment(ref exceptionCount);
            }
        })).ToArray();

#pragma warning disable xUnit1031 // Do not use blocking task operations in test method
        Task.WaitAll(tasks);
#pragma warning restore xUnit1031 // Do not use blocking task operations in test method

        Assert.NotNull(successResult);
        Assert.Equal("Thread safety test", successResult);
        Assert.Equal(9, exceptionCount);
    }

    /// <summary>
    /// Creates a <see cref="SelfDestructSecret"/> by copying source bytes into a born-pinned buffer.
    /// </summary>
    private static SelfDestructSecret CreatePlaintext(byte[] source)
    {
        var buffer = new PinnedBuffer<byte>(source.Length);
        source.CopyTo(buffer.Span);
        return new SelfDestructSecret(buffer);
    }

    /// <summary>
    /// Creates a <see cref="SelfDestructSecret"/> and exposes the backing array for zeroing verification.
    /// </summary>
    private static SelfDestructSecret CreatePlaintext(byte[] source, out byte[] backingArray)
    {
        var buffer = new PinnedBuffer<byte>(source.Length);
        source.CopyTo(buffer.Span);
        backingArray = GetBackingArray(buffer);
        return new SelfDestructSecret(buffer);
    }

    private static byte[] GetBackingArray(PinnedBuffer<byte> buffer)
    {
        var field = typeof(PinnedBuffer<byte>).GetField("_buffer", BindingFlags.NonPublic | BindingFlags.Instance)!;
        return (byte[])field.GetValue(buffer)!;
    }
}
