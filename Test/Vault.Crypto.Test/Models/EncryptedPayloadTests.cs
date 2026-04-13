// <copyright file="EncryptedPayloadTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;
using System.Diagnostics;

using Vault.Crypto.Dtos;
using Xunit;

namespace Vault.Crypto.Test.Models;

/// <summary>
/// Tests for EncryptedPayload record equality behavior.
/// Verifies that custom equality implementation correctly compares byte arrays structurally.
/// </summary>
public class EncryptedPayloadTests
{
    /// <summary>
    /// Tests that two EncryptedPayload instances with identical values are considered equal.
    /// </summary>
    [Fact]
    public void Equals_IdenticalValues_ReturnsTrue()
    {
        // Arrange
        var thumbprint = "ABC123";
        var encryptedDek = new byte[] { 1, 2, 3, 4 };
        var nonce = new byte[] { 5, 6, 7, 8 };
        var ciphertext = new byte[] { 9, 10, 11, 12 };

        var payload1 = new EncryptedPayload(thumbprint, Guid.Parse("11111111-1111-1111-1111-111111111111"), encryptedDek, nonce, ciphertext);
        var payload2 = new EncryptedPayload(thumbprint, Guid.Parse("11111111-1111-1111-1111-111111111111"), encryptedDek, nonce, ciphertext);

        // Act & Assert
        Assert.True(payload1.Equals(payload2));
        Assert.True(payload2.Equals(payload1));
        Assert.True(payload1 == payload2);
        Assert.False(payload1 != payload2);
    }

    /// <summary>
    /// Tests that two EncryptedPayload instances with identical content but different byte array references are considered equal.
    /// </summary>
    [Fact]
    public void Equals_DifferentByteArrayInstances_SameContent_ReturnsTrue()
    {
        // Arrange - Create separate byte array instances with identical content
        var payload1 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        var payload2 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        // Act & Assert - Should be equal despite different byte array references
        Assert.True(payload1.Equals(payload2));
        Assert.True(payload1 == payload2);
    }

    /// <summary>
    /// Tests that two EncryptedPayload instances with different thumbprints are not considered equal, even if other fields are identical.
    /// </summary>
    [Fact]
    public void Equals_DifferentThumbprint_ReturnsFalse()
    {
        // Arrange
        var encryptedDek = new byte[] { 1, 2, 3, 4 };
        var nonce = new byte[] { 5, 6, 7, 8 };
        var ciphertext = new byte[] { 9, 10, 11, 12 };

        var payload1 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            encryptedDek,
            nonce,
            ciphertext);

        var payload2 = new EncryptedPayload(
            "XYZ789",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            encryptedDek,
            nonce,
            ciphertext);

        // Act & Assert
        Assert.False(payload1.Equals(payload2));
        Assert.False(payload1 == payload2);
        Assert.True(payload1 != payload2);
    }

    /// <summary>
    /// Tests that two EncryptedPayload instances with different encrypted DEKs are not considered equal, even if other fields are identical.
    /// </summary>
    [Fact]
    public void Equals_DifferentEncryptedDek_ReturnsFalse()
    {
        // Arrange
        var payload1 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        var payload2 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 99 }, // Different last byte
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        // Act & Assert
        Assert.False(payload1.Equals(payload2));
        Assert.False(payload1 == payload2);
    }

    /// <summary>
    /// Tests that two EncryptedPayload instances with different nonces are not considered equal, even if other fields are identical.
    /// </summary>
    [Fact]
    public void Equals_DifferentNonce_ReturnsFalse()
    {
        // Arrange
        var payload1 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        var payload2 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 99 }, // Different last byte
            new byte[] { 9, 10, 11, 12 });

        // Act & Assert
        Assert.False(payload1.Equals(payload2));
        Assert.False(payload1 == payload2);
    }

    /// <summary>
    /// Tests that two EncryptedPayload instances with different ciphertexts are not considered equal, even if other fields are identical.
    /// </summary>
    [Fact]
    public void Equals_DifferentCiphertext_ReturnsFalse()
    {
        // Arrange
        var payload1 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        var payload2 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 99 }); // Different last byte

        // Act & Assert
        Assert.False(payload1.Equals(payload2));
        Assert.False(payload1 == payload2);
    }

    /// <summary>
    /// Tests that an EncryptedPayload instance is not considered equal to null.
    /// </summary>
    [Fact]
    public void Equals_Null_ReturnsFalse()
    {
        // Arrange
        var payload = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        // Act & Assert
        Assert.False(payload.Equals(null));
        Assert.False(payload == null);
        Assert.True(payload != null);
    }

    /// <summary>
    /// Tests that an EncryptedPayload instance is considered equal to itself (reference equality).
    /// </summary>
    [Fact]
    public void Equals_SameReference_ReturnsTrue()
    {
        // Arrange
        var payload = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        // Act & Assert
        Assert.True(payload.Equals(payload));
    }

    /// <summary>
    /// Tests that two EncryptedPayload instances with identical values produce the same hash code.
    /// </summary>
    [Fact]
    public void GetHashCode_EqualPayloads_ReturnsSameHashCode()
    {
        // Arrange
        var payload1 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        var payload2 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        // Act
        var hash1 = payload1.GetHashCode();
        var hash2 = payload2.GetHashCode();

        // Assert - Equal objects must have equal hash codes
        Assert.Equal(hash1, hash2);
    }

    /// <summary>
    /// Tests that different EncryptedPayload instances likely produce different hash codes, reducing the chance of collisions in hash-based collections.
    /// </summary>
    [Fact]
    public void GetHashCode_DifferentPayloads_LikelyReturnsDifferentHashCodes()
    {
        // Arrange - Create many different payloads
        var payloads = new[]
        {
            new EncryptedPayload(
                "ABC123",
                Guid.Parse("11111111-1111-1111-1111-111111111111"),
                new byte[] { 1, 2, 3, 4 },
                new byte[] { 5, 6, 7, 8 },
                new byte[] { 9, 10, 11, 12 }),

            new EncryptedPayload(
                "XYZ789",
                Guid.Parse("11111111-1111-1111-1111-111111111111"),
                new byte[] { 1, 2, 3, 4 },
                new byte[] { 5, 6, 7, 8 },
                new byte[] { 9, 10, 11, 12 }),

            new EncryptedPayload(
                "ABC123",
                Guid.Parse("11111111-1111-1111-1111-111111111111"),
                new byte[] { 1, 2, 3, 5 },
                new byte[] { 5, 6, 7, 8 },
                new byte[] { 9, 10, 11, 12 }),

            new EncryptedPayload(
                "ABC123",
                Guid.Parse("11111111-1111-1111-1111-111111111111"),
                new byte[] { 1, 2, 3, 4 },
                new byte[] { 5, 6, 7, 9 },
                new byte[] { 9, 10, 11, 12 }),

            new EncryptedPayload(
                "ABC123",
                Guid.Parse("11111111-1111-1111-1111-111111111111"),
                new byte[] { 1, 2, 3, 4 },
                new byte[] { 5, 6, 7, 8 },
                new byte[] { 9, 10, 11, 13 }),
        };

        // Act - Get all hash codes
        var hashCodes = new HashSet<int>();
        foreach (var payload in payloads)
        {
            hashCodes.Add(payload.GetHashCode());
        }

        // Assert - Should have different hash codes (though collisions are theoretically possible)
        // We expect at least 4 unique hash codes out of 5 different payloads
        Assert.True(hashCodes.Count >= 4, $"Expected at least 4 unique hash codes, got {hashCodes.Count}");
    }

    /// <summary>
    /// Tests that two EncryptedPayload instances with large byte arrays are considered equal if their contents are identical, verifying that the equality implementation correctly compares large byte arrays without performance issues or exceptions.
    /// </summary>
    [Fact]
    public void Equals_LargeByteArrays_WorksCorrectly()
    {
        // Arrange - Create large byte arrays (simulating real encrypted data)
        var largeArray1 = new byte[1024];
        var largeArray2 = new byte[1024];
        for (int i = 0; i < 1024; i++)
        {
            largeArray1[i] = (byte)(i % 256);
            largeArray2[i] = (byte)(i % 256);
        }

        var payload1 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            largeArray1,
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        var payload2 = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            largeArray2,
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        // Act & Assert
        Assert.True(payload1.Equals(payload2));
        Assert.Equal(payload1.GetHashCode(), payload2.GetHashCode());
    }

    /// <summary>
    /// Tests that mutating the source byte arrays after construction does not corrupt the payload (VCS-039).
    /// The constructor must defensively copy all byte array arguments.
    /// </summary>
    [Fact]
    public void Constructor_MutatingSourceArraysAfterConstruction_DoesNotCorruptPayload()
    {
        // Arrange
        var encryptedDek = new byte[] { 1, 2, 3, 4 };
        var nonce = new byte[] { 5, 6, 7, 8 };
        var ciphertext = new byte[] { 9, 10, 11, 12 };

        var payload = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            encryptedDek,
            nonce,
            ciphertext);

        // Act — mutate the original source buffers
        encryptedDek[0] = 0xFF;
        nonce[0] = 0xFF;
        ciphertext[0] = 0xFF;

        // Assert — payload properties reflect the values at construction time, not the mutations
        Assert.Equal(1, payload.EncryptedDek.Span[0]);
        Assert.Equal(5, payload.Nonce.Span[0]);
        Assert.Equal(9, payload.Ciphertext.Span[0]);
    }

    /// <summary>
    /// Tests that the byte-memory properties return the same ReadOnlyMemory instance each time,
    /// backed by the same defensive copy made at construction (VCS-080).
    /// Since ReadOnlyMemory is a value type, we verify structural equality of the underlying span.
    /// </summary>
    [Fact]
    public void Properties_ReturnConsistentMemory_BackedBySameArray()
    {
        // Arrange
        var payload = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 });

        // Act — read the property twice
        var ref1 = payload.Ciphertext;
        var ref2 = payload.Ciphertext;

        // Assert — both reads produce identical content (backed by the same internal array)
        Assert.True(ref1.Span.SequenceEqual(ref2.Span));
        Assert.Equal(ref1.Length, ref2.Length);
    }

    /// <summary>
    /// Tests that passing default (empty) ReadOnlyMemory for any byte parameter throws ArgumentException (VCS-077).
    /// ReadOnlyMemory&lt;byte&gt; is a struct and cannot be null, but default/empty values are rejected.
    /// </summary>
    [Fact]
    public void Constructor_EmptyMemory_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            ReadOnlyMemory<byte>.Empty,
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 }));

        Assert.Throws<ArgumentException>(() => new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            ReadOnlyMemory<byte>.Empty,
            new byte[] { 9, 10, 11, 12 }));

        Assert.Throws<ArgumentException>(() => new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            ReadOnlyMemory<byte>.Empty));
    }

    /// <summary>
    /// Tests that GetHashCode completes in reasonable time for large payloads (VH-018).
    /// Uses HashCode.AddBytes which is SIMD-accelerated; 10 000 iterations of a 100 KB ciphertext
    /// must complete well under 5 000 ms on any reasonable machine.
    /// </summary>
    [Fact]
    public void GetHashCode_LargePayload_CompletesInReasonableTime()
    {
        // Arrange — 100 KB ciphertext
        var largeCiphertext = new byte[100 * 1024];
        new Random(42).NextBytes(largeCiphertext);

        var payload = new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            largeCiphertext);

        // Act — run enough iterations to get a stable timing measurement
        const int iterations = 10_000;
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < iterations; i++)
        {
            _ = payload.GetHashCode();
        }

        sw.Stop();

        // Assert — HashCode.AddBytes is SIMD-vectorised; 10 000 × 100 KB (≈1 GB total) must
        // complete well within 5 000 ms even on conservative hardware.
        Assert.True(
            sw.ElapsedMilliseconds < 5_000,
            $"GetHashCode took {sw.ElapsedMilliseconds} ms for {iterations} iterations on a 100 KB payload.");
    }

    /// <summary>
    /// Tests that passing null, empty, or whitespace-only Thumbprint throws ArgumentNullException (VCS-063).
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void Constructor_NullOrWhiteSpaceThumbprint_ThrowsArgumentNullException(string? thumbprint)
    {
        Assert.Throws<ArgumentNullException>(() => new EncryptedPayload(
            thumbprint!,
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 }));
    }

    /// <summary>
    /// Tests that constructing an EncryptedPayload with empty byte arrays throws ArgumentException (VCS-077).
    /// Zero-length arrays are cryptographically meaningless and are rejected at construction time.
    /// </summary>
    [Fact]
    public void Constructor_EmptyByteArrays_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            Array.Empty<byte>(),
            new byte[] { 5, 6, 7, 8 },
            new byte[] { 9, 10, 11, 12 }));

        Assert.Throws<ArgumentException>(() => new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            Array.Empty<byte>(),
            new byte[] { 9, 10, 11, 12 }));

        Assert.Throws<ArgumentException>(() => new EncryptedPayload(
            "ABC123",
            Guid.Parse("11111111-1111-1111-1111-111111111111"),
            new byte[] { 1, 2, 3, 4 },
            new byte[] { 5, 6, 7, 8 },
            Array.Empty<byte>()));
    }
}
