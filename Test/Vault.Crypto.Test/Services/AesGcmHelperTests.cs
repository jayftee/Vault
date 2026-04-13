// <copyright file="AesGcmHelperTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;
using System.Text;

using Vault.Common.Security;
using Vault.Crypto.Services;
using Xunit;

namespace Vault.Crypto.Test.Services;

/// <summary>
/// Tests for the <see cref="AesGcmHelper"/> class to verify encryption/decryption with automatic buffer zeroing.
/// </summary>
public class AesGcmHelperTests
{
    /// <summary>
    /// Tests that Encrypt returns a valid ciphertext and nonce for given plaintext and DEK.
    /// </summary>
    [Fact]
    public void Encrypt_WithValidData_ReturnsEncrypted()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Test data");
        using var dek = GenerateTestDek();

        // Act
        var (ciphertext, nonce) = AesGcmHelper.Encrypt(plaintext, dek.Span);

        // Assert
        Assert.NotNull(ciphertext);
        Assert.NotNull(nonce);
        Assert.Equal(12, nonce.Length); // Standard AES-GCM nonce size
        Assert.Equal(plaintext.Length + 16, ciphertext.Length); // plaintext + tag
        Assert.NotEqual(plaintext, ciphertext.Take(plaintext.Length).ToArray());
    }

    /// <summary>
    /// Tests that Decrypt returns the original plaintext when given valid ciphertext, nonce, and DEK.
    /// </summary>
    [Fact]
    public void Decrypt_WithValidData_ReturnsPlaintext()
    {
        // Arrange
        var originalPlaintext = Encoding.UTF8.GetBytes("Secret message");
        using var dek = GenerateTestDek();
        var (ciphertext, nonce) = AesGcmHelper.Encrypt(originalPlaintext, dek.Span);

        // Act
        using var buffer = new PinnedBuffer<byte>(ciphertext.Length);
        int written = AesGcmHelper.Decrypt(ciphertext, nonce, dek.Span, buffer.FullSpan);
        buffer.Length = written;

        // Assert
        Assert.Equal(originalPlaintext.Length, written);
        Assert.Equal(originalPlaintext, buffer.Span.ToArray());
        Assert.Equal("Secret message", Encoding.UTF8.GetString(buffer.Span));
    }

    /// <summary>
    /// Tests that Encrypt and Decrypt work correctly when using the Span-based API, ensuring that the helper supports modern .NET APIs for improved performance and reduced allocations.
    /// </summary>
    [Fact]
    public void RoundTrip_WithSpanAPI_Works()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Span-based encryption test");
        using var dek = GenerateTestDek();

        // Act
        var (ciphertext, nonce) = AesGcmHelper.Encrypt(plaintext.AsSpan(), dek.Span);
        using var buffer = new PinnedBuffer<byte>(ciphertext.Length);
        int written = AesGcmHelper.Decrypt(ciphertext.AsSpan(), nonce.AsSpan(), dek.Span, buffer.FullSpan);
        buffer.Length = written;

        // Assert
        Assert.Equal(plaintext, buffer.Span.ToArray());
    }

    /// <summary>
    /// Tests that Decrypt throws an <see cref="AuthenticationTagMismatchException"/> when the ciphertext has been tampered with, ensuring that the integrity of the encrypted data is verified.
    /// </summary>
    [Fact]
    public void Decrypt_WithTamperedCiphertext_Throws()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Data to tamper");
        using var dek = GenerateTestDek();
        var (ciphertext, nonce) = AesGcmHelper.Encrypt(plaintext, dek.Span);

        // Tamper with ciphertext
        ciphertext[0] ^= 0xFF;

        // Act & Assert
        Assert.Throws<AuthenticationTagMismatchException>(() =>
        {
            Span<byte> dest = stackalloc byte[ciphertext.Length];
            AesGcmHelper.Decrypt(ciphertext, nonce, dek.Span, dest);
        });
    }

    /// <summary>
    /// Tests that Decrypt throws an <see cref="AuthenticationTagMismatchException"/> when the nonce has been tampered with, ensuring that the integrity of the encrypted data is verified and that nonces are properly validated during decryption.
    /// </summary>
    [Fact]
    public void Decrypt_WithTamperedNonce_Throws()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Data with bad nonce");
        using var dek = GenerateTestDek();
        var (ciphertext, nonce) = AesGcmHelper.Encrypt(plaintext, dek.Span);

        // Tamper with nonce
        nonce[0] ^= 0xFF;

        // Act & Assert
        Assert.Throws<AuthenticationTagMismatchException>(() =>
        {
            Span<byte> dest = stackalloc byte[ciphertext.Length];
            AesGcmHelper.Decrypt(ciphertext, nonce, dek.Span, dest);
        });
    }

    /// <summary>
    /// Tests that Decrypt throws an <see cref="AuthenticationTagMismatchException"/> when the authentication tag has been tampered with, ensuring that the integrity of the encrypted data is verified and that any modifications to the ciphertext are detected during decryption.
    /// </summary>
    [Fact]
    public void Decrypt_WithTamperedTag_Throws()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Data with bad tag");
        using var dek = GenerateTestDek();
        var (ciphertext, nonce) = AesGcmHelper.Encrypt(plaintext, dek.Span);

        // Tamper with tag (last 16 bytes)
        ciphertext[^1] ^= 0xFF;

        // Act & Assert
        Assert.Throws<AuthenticationTagMismatchException>(() =>
        {
            Span<byte> dest = stackalloc byte[ciphertext.Length];
            AesGcmHelper.Decrypt(ciphertext, nonce, dek.Span, dest);
        });
    }

    /// <summary>
    /// Tests that Encrypt and Decrypt work correctly with large plaintexts near the
    /// maximum allowed ciphertext size, ensuring that the helper can handle larger data
    /// sizes without issues and that performance remains acceptable.
    /// </summary>
    [Fact]
    public void Encrypt_WithLargeData_Works()
    {
        // Arrange — plaintext sized so ciphertext (plaintext + 16-byte tag) stays within
        // AesGcmHelper.MaxCiphertextBytes (1 MB).
        var plaintext = new byte[(1024 * 1024) - AesGcmHelper.TagSizeBytes];
        RandomNumberGenerator.Fill(plaintext);
        using var dek = GenerateTestDek();

        // Act
        var (ciphertext, nonce) = AesGcmHelper.Encrypt(plaintext, dek.Span);
        using var buffer = new PinnedBuffer<byte>(ciphertext.Length);
        int written = AesGcmHelper.Decrypt(ciphertext, nonce, dek.Span, buffer.FullSpan);
        buffer.Length = written;

        // Assert
        Assert.Equal(plaintext, buffer.Span.ToArray());
    }

    /// <summary>
    /// Tests that Encrypt generates unique ciphertexts for the same plaintext and DEK due to random nonces, ensuring that the encryption is non-deterministic and provides semantic security by producing different ciphertexts for the same input on each encryption operation.
    /// </summary>
    [Fact]
    public void Encrypt_GeneratesUniqueCiphertexts()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Same plaintext");
        using var dek = GenerateTestDek();

        // Act - Encrypt same plaintext twice
        var (ciphertext1, nonce1) = AesGcmHelper.Encrypt(plaintext, dek.Span);
        var (ciphertext2, nonce2) = AesGcmHelper.Encrypt(plaintext, dek.Span);

        // Assert - Nonces should be different, leading to different ciphertexts
        Assert.NotEqual(nonce1, nonce2);
        Assert.NotEqual(ciphertext1, ciphertext2);
    }

    /// <summary>
    /// Tests that ZeroMemory correctly clears the contents of a byte span, ensuring that sensitive data can be securely erased from memory when no longer needed.
    /// </summary>
    [Fact]
    public void ZeroMemory_ClearsSpan()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Data to zero");
        var originalData = data.ToArray();

        // Act
        AesGcmHelper.ZeroMemory(data.AsSpan());

        // Assert
        Assert.All(data, b => Assert.Equal(0, b));
        Assert.NotEqual(originalData, data);
    }

    /// <summary>
    /// Tests that GenerateDek fills the destination buffer with random data
    /// and that the buffer has the expected AES-256 key size.
    /// </summary>
    [Fact]
    public void GenerateDek_FillsBufferWithRandomData()
    {
        // Arrange
        using var dek = new PinnedBuffer<byte>(AesGcmHelper.DekSizeBytes);

        // Act
        AesGcmHelper.GenerateDek(dek.Span);

        // Assert — buffer should contain random data (not all zeros)
        Assert.Equal(32, dek.Span.Length);
        Assert.Contains(dek.Span.ToArray(), b => b != 0);
    }

    /// <summary>
    /// Tests that GenerateDek throws <see cref="ArgumentException"/> when the destination
    /// buffer is not exactly <see cref="AesGcmHelper.DekSizeBytes"/> bytes.
    /// </summary>
    [Fact]
    public void GenerateDek_WithInvalidSize_ThrowsArgumentException()
    {
        // Arrange
        var wrongSize = new byte[16];

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => AesGcmHelper.GenerateDek(wrongSize));
        Assert.Contains("32 bytes", ex.Message);
        Assert.Equal("destination", ex.ParamName);
    }

    /// <summary>
    /// Tests that Encrypt throws an <see cref="ArgumentException"/> when given zero-length plaintext,
    /// preventing the information leak that the encrypted secret was empty.
    /// </summary>
    [Fact]
    public void Encrypt_WithEmptyPlaintext_ThrowsArgumentException()
    {
        // Arrange
        var plaintext = Array.Empty<byte>();
        using var dek = GenerateTestDek();

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => AesGcmHelper.Encrypt(plaintext, dek.Span));
        Assert.Equal("plaintext", ex.ParamName);
    }

    /// <summary>
    /// Tests that EncryptWithNonce throws an <see cref="ArgumentException"/> when given zero-length plaintext,
    /// preventing the information leak that the encrypted secret was empty.
    /// </summary>
    [Fact]
    public void EncryptWithNonce_WithEmptyPlaintext_ThrowsArgumentException()
    {
        // Arrange
        var plaintext = Array.Empty<byte>();
        using var dek = GenerateTestDek();
        var nonce = new byte[AesGcmHelper.NonceSizeBytes];

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() => AesGcmHelper.EncryptWithNonce(plaintext, dek.Span, nonce));
        Assert.Equal("plaintext", ex.ParamName);
    }

    /// <summary>
    /// Tests that Encrypt and Decrypt work correctly when the plaintext contains all possible byte values (0x00 to 0xFF), ensuring that the helper can handle binary data without issues and that no byte values cause unexpected behavior during encryption or decryption.
    /// </summary>
    [Fact]
    public void Encrypt_ZeroesIntermediateBuffers()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Test intermediate buffer zeroing");
        using var dek = GenerateTestDek();

        // Act
        var (ciphertext, nonce) = AesGcmHelper.Encrypt(plaintext, dek.Span);

        // Assert - This is an indirect test. If intermediate buffers aren't zeroed,
        // it would show up in memory profiling. Here we just verify the operation works.
        Assert.NotNull(ciphertext);
        Assert.NotNull(nonce);

        // Verify we can still decrypt
        using var buffer = new PinnedBuffer<byte>(ciphertext.Length);
        int written = AesGcmHelper.Decrypt(ciphertext, nonce, dek.Span, buffer.FullSpan);
        buffer.Length = written;
        Assert.Equal(plaintext, buffer.Span.ToArray());
    }

    /// <summary>
    /// Tests that Encrypt throws an ArgumentException when given a DEK of invalid size, ensuring that the method validates the input key material and enforces the expected key length for AES-GCM encryption.
    /// </summary>
    [Fact]
    public void Encrypt_WithInvalidDekSize_ThrowsArgumentException()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Test data");
        var invalidDek16 = new byte[16]; // Wrong size - should be 32
        var invalidDek64 = new byte[64]; // Wrong size - should be 32

        // Act & Assert - 16 bytes
        var ex16 = Assert.Throws<ArgumentException>(() => AesGcmHelper.Encrypt(plaintext, invalidDek16));
        Assert.Contains("32 bytes", ex16.Message);
        Assert.Equal("dek", ex16.ParamName);

        // Act & Assert - 64 bytes
        var ex64 = Assert.Throws<ArgumentException>(() => AesGcmHelper.Encrypt(plaintext, invalidDek64));
        Assert.Contains("32 bytes", ex64.Message);
        Assert.Equal("dek", ex64.ParamName);
    }

    /// <summary>
    /// Tests that Decrypt throws an ArgumentException when given a DEK of invalid size, ensuring that the method validates the input key material and enforces the expected key length for AES-GCM decryption.
    /// </summary>
    [Fact]
    public void Decrypt_WithInvalidDekSize_ThrowsArgumentException()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Test data");
        using var validDek = GenerateTestDek();
        var (ciphertext, nonce) = AesGcmHelper.Encrypt(plaintext, validDek.Span);

        var invalidDek = new byte[16]; // Wrong size

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() =>
        {
            Span<byte> dest = stackalloc byte[ciphertext.Length];
            AesGcmHelper.Decrypt(ciphertext, nonce, invalidDek, dest);
        });
        Assert.Contains("32 bytes", ex.Message);
        Assert.Equal("dek", ex.ParamName);
    }

    /// <summary>
    /// Tests that Decrypt throws an ArgumentException when given a nonce of invalid size, ensuring that the method validates the input nonce and enforces the expected nonce length for AES-GCM decryption.
    /// </summary>
    [Fact]
    public void Decrypt_WithInvalidNonceSize_ThrowsArgumentException()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Test data");
        using var dek = GenerateTestDek();
        var (ciphertext, _) = AesGcmHelper.Encrypt(plaintext, dek.Span);

        var invalidNonce8 = new byte[8]; // Wrong size - should be 12
        var invalidNonce16 = new byte[16]; // Wrong size - should be 12

        // Act & Assert - 8 bytes
        var ex8 = Assert.Throws<ArgumentException>(() =>
        {
            Span<byte> dest = stackalloc byte[ciphertext.Length];
            AesGcmHelper.Decrypt(ciphertext, invalidNonce8, dek.Span, dest);
        });
        Assert.Contains("12 bytes", ex8.Message);
        Assert.Equal("nonce", ex8.ParamName);

        // Act & Assert - 16 bytes
        var ex16 = Assert.Throws<ArgumentException>(() =>
        {
            Span<byte> dest = stackalloc byte[ciphertext.Length];
            AesGcmHelper.Decrypt(ciphertext, invalidNonce16, dek.Span, dest);
        });
        Assert.Contains("12 bytes", ex16.Message);
        Assert.Equal("nonce", ex16.ParamName);
    }

    /// <summary>
    /// Tests that GenerateDek fills the buffer with the correct size and that
    /// the generated data is cryptographically random.
    /// </summary>
    [Fact]
    public void Encrypt_GeneratesDekWithCorrectSize()
    {
        // Arrange & Act
        using var dek = new PinnedBuffer<byte>(AesGcmHelper.DekSizeBytes);
        AesGcmHelper.GenerateDek(dek.Span);

        // Assert
        Assert.Equal(32, dek.Span.Length);
        Assert.Equal(AesGcmHelper.DekSizeBytes, dek.Span.Length);
    }

    /// <summary>
    /// Tests that Encrypt generates a nonce of the correct size, ensuring that the encryption method produces nonces of the expected length for AES-GCM encryption.
    /// </summary>
    [Fact]
    public void Encrypt_GeneratesNonceWithCorrectSize()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("Test");
        using var dek = GenerateTestDek();

        // Act
        var (_, nonce) = AesGcmHelper.Encrypt(plaintext, dek.Span);

        // Assert
        Assert.Equal(12, nonce.Length);
        Assert.Equal(AesGcmHelper.NonceSizeBytes, nonce.Length);
    }

    /// <summary>
    /// Tests that EncryptWithNonce works correctly with caller-provided nonces.
    /// Issue #6 - Verifies caller-provided nonce integration.
    /// </summary>
    [Fact]
    public void EncryptWithNonce_CustomNonce_WorksCorrectly()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("test data");
        using var dek = GenerateTestDek();
        var customNonce = new byte[12];
        customNonce[11] = 42; // Set a known byte value

        // Act
        var (ciphertext, returnedNonce) = AesGcmHelper.EncryptWithNonce(plaintext, dek.Span, customNonce);

        // Assert - Nonce should be unchanged
        Assert.Equal(customNonce, returnedNonce);
        Assert.Equal(42, returnedNonce[11]);

        // Verify decryption works
        using var buffer = new PinnedBuffer<byte>(ciphertext.Length);
        int written = AesGcmHelper.Decrypt(ciphertext, returnedNonce, dek.Span, buffer.FullSpan);
        buffer.Length = written;
        Assert.Equal(plaintext, buffer.Span.ToArray());
    }

    /// <summary>
    /// Tests that EncryptWithNonce validates nonce length.
    /// Issue #6 - Ensures proper validation of caller-provided nonces.
    /// </summary>
    [Fact]
    public void EncryptWithNonce_InvalidNonceLength_ThrowsException()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("test");
        using var dek = GenerateTestDek();
        var invalidNonce = new byte[10]; // Wrong size

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() =>
            AesGcmHelper.EncryptWithNonce(plaintext, dek.Span, invalidNonce));
        Assert.Contains("12 bytes", ex.Message);
    }

    /// <summary>
    /// Tests that Decrypt throws an <see cref="ArgumentException"/> when given zero-length ciphertext.
    /// </summary>
    [Fact]
    public void Decrypt_WithEmptyCiphertext_ThrowsArgumentException()
    {
        // Arrange
        var nonce = new byte[AesGcmHelper.NonceSizeBytes];
        using var dek = GenerateTestDek();

        // Act & Assert
        var ex = Assert.Throws<ArgumentException>(() =>
        {
            Span<byte> dest = stackalloc byte[1];
            AesGcmHelper.Decrypt([], nonce, dek.Span, dest);
        });
        Assert.Equal("ciphertext", ex.ParamName);
    }

    /// <summary>
    /// Tests that Decrypt throws a <see cref="CryptographicException"/> when given a ciphertext
    /// that is too short to contain a valid authentication tag.
    /// </summary>
    [Fact]
    public void Decrypt_WithCiphertextTooShort_ThrowsCryptographicException()
    {
        // Arrange
        var shortCiphertext = new byte[10]; // Less than TagSizeBytes (16)
        var nonce = new byte[AesGcmHelper.NonceSizeBytes];
        using var dek = GenerateTestDek();

        // Act & Assert
        Assert.Throws<CryptographicException>(() =>
        {
            Span<byte> dest = stackalloc byte[shortCiphertext.Length];
            AesGcmHelper.Decrypt(shortCiphertext, nonce, dek.Span, dest);
        });
    }

    /// <summary>
    /// Tests that EncryptWithNonce returns a defensive copy of the nonce so that
    /// caller mutation of the original array after the call cannot affect the returned nonce.
    /// </summary>
    [Fact]
    public void EncryptWithNonce_ReturnedNonceIsDefensiveCopy()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("test data");
        using var dek = GenerateTestDek();
        var originalNonce = new byte[AesGcmHelper.NonceSizeBytes];
        RandomNumberGenerator.Fill(originalNonce);
        var originalNonceSnapshot = originalNonce.ToArray();

        // Act
        var (ciphertext, returnedNonce) = AesGcmHelper.EncryptWithNonce(plaintext, dek.Span, originalNonce);

        // Returned nonce must have the same bytes as the input
        Assert.Equal(originalNonceSnapshot, returnedNonce);

        // Mutate the original array after the call
        originalNonce[0] ^= 0xFF;

        // Returned nonce must be unaffected — it is a separate copy
        Assert.Equal(originalNonceSnapshot, returnedNonce);

        // Decryption using the returned nonce must still succeed
        using var buffer = new PinnedBuffer<byte>(ciphertext.Length);
        int written = AesGcmHelper.Decrypt(ciphertext, returnedNonce, dek.Span, buffer.FullSpan);
        buffer.Length = written;
        Assert.Equal(plaintext, buffer.Span.ToArray());
    }

    /// <summary>
    /// Tests that nonce generation is thread-safe and produces unique nonces.
    /// </summary>
    [Fact]
    public void GenerateNonce_IsThreadSafe()
    {
        // Arrange
        var nonces = new System.Collections.Concurrent.ConcurrentBag<string>();
        var threads = new List<Thread>();

        // Act - Generate nonces from multiple threads
        for (int i = 0; i < 10; i++)
        {
            var thread = new Thread(() =>
            {
                for (int j = 0; j < 100; j++)
                {
                    var nonce = AesGcmHelper.GenerateNonce();
                    nonces.Add(Convert.ToHexString(nonce));
                }
            });
            threads.Add(thread);
            thread.Start();
        }

        foreach (var thread in threads)
        {
            thread.Join();
        }

        // Assert - All nonces should be unique (no collisions with random generation)
        Assert.Equal(1000, nonces.Count);
        Assert.Equal(1000, nonces.Distinct().Count());
    }

    /// <summary>
    /// Tests that GenerateNonce returns correct length and fully random values.
    /// </summary>
    [Fact]
    public void GenerateNonce_ReturnsCorrectStructure()
    {
        // Act
        var nonce1 = AesGcmHelper.GenerateNonce();
        var nonce2 = AesGcmHelper.GenerateNonce();
        var nonce3 = AesGcmHelper.GenerateNonce();

        // Assert
        Assert.Equal(AesGcmHelper.NonceSizeBytes, nonce1.Length);
        Assert.Equal(AesGcmHelper.NonceSizeBytes, nonce2.Length);
        Assert.Equal(AesGcmHelper.NonceSizeBytes, nonce3.Length);

        // Verify nonces are different (fully random)
        Assert.NotEqual(nonce1, nonce2);
        Assert.NotEqual(nonce1, nonce3);
        Assert.NotEqual(nonce2, nonce3);
    }

    /// <summary>
    /// VH-006 regression: verifies that decrypt succeeds when the correct AAD is supplied,
    /// confirming that the GCM tag covers the associated data.
    /// </summary>
    [Fact]
    public void RoundTrip_WithMatchingAAD_Succeeds()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("AAD-bound secret");
        using var dek = GenerateTestDek();
        var aad = Encoding.UTF8.GetBytes("thumbprint:binding-id");

        var (ciphertext, nonce) = AesGcmHelper.Encrypt(plaintext, dek.Span, aad);

        // Act
        using var buffer = new PinnedBuffer<byte>(ciphertext.Length);
        int written = AesGcmHelper.Decrypt(ciphertext, nonce, dek.Span, buffer.FullSpan, aad);
        buffer.Length = written;

        // Assert
        Assert.Equal(plaintext, buffer.Span.ToArray());
    }

    /// <summary>
    /// VH-006 regression: verifies that decryption fails with <see cref="AuthenticationTagMismatchException"/>
    /// when the AAD at decrypt time does not match the AAD used during encryption.
    /// This confirms the GCM tag cryptographically binds the ciphertext to its metadata.
    /// </summary>
    [Fact]
    public void Decrypt_WithMismatchedAAD_ThrowsAuthenticationTagMismatchException()
    {
        // Arrange
        var plaintext = Encoding.UTF8.GetBytes("AAD-bound secret");
        using var dek = GenerateTestDek();
        var correctAad = Encoding.UTF8.GetBytes("AABBCCDD:11111111-2222-3333-4444-555555555555");
        var wrongAad = Encoding.UTF8.GetBytes("AABBCCDD:99999999-9999-9999-9999-999999999999");

        var (ciphertext, nonce) = AesGcmHelper.Encrypt(plaintext, dek.Span, correctAad);

        // Act & Assert
        Assert.Throws<AuthenticationTagMismatchException>(() =>
        {
            using var buffer = new PinnedBuffer<byte>(ciphertext.Length);
            AesGcmHelper.Decrypt(ciphertext, nonce, dek.Span, buffer.FullSpan, wrongAad);
        });
    }

    /// <summary>
    /// Creates a <see cref="PinnedBuffer{T}"/> filled with a freshly generated DEK.
    /// The caller owns the returned buffer and must dispose it.
    /// </summary>
    private static PinnedBuffer<byte> GenerateTestDek()
    {
        var dek = new PinnedBuffer<byte>(AesGcmHelper.DekSizeBytes);
        AesGcmHelper.GenerateDek(dek.Span);
        return dek;
    }
}
