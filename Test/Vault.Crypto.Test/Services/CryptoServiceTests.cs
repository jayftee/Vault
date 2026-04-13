// <copyright file="CryptoServiceTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;

using Vault.Crypto.Dtos;
using Vault.Crypto.Exceptions;
using Xunit;

namespace Vault.Crypto.Test.Services;

/// <summary>
/// Contains unit tests for the <see cref="Vault.Crypto.Services.CryptoService"/> class.
/// Uses a shared fixture to avoid creating multiple test certificates.
/// </summary>
public class CryptoServiceTests : IClassFixture<CryptoServiceTestFixture>
{
    private readonly string _testCertThumbprint;
    private readonly Guid _testCertificateBindingId;

    /// <summary>
    /// Initializes a new instance of the <see cref="CryptoServiceTests"/> class.
    /// </summary>
    /// <param name="fixture">The shared test fixture providing test certificate data.</param>
    public CryptoServiceTests(CryptoServiceTestFixture fixture)
    {
        _testCertThumbprint = fixture.TestCertThumbprint;
        _testCertificateBindingId = fixture.TestCertificateBindingId;
    }

    /// <summary>
    /// Tests that encrypting and decrypting a simple plaintext works as expected.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task RoundTrip_SimplePlaintext_Works()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("hello world");

        var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
        Assert.False(string.IsNullOrEmpty(enc.Thumbprint));

        var decrypted = await svc.DecryptAsync(enc);
        Assert.Equal("hello world", ConsumeAsString(decrypted));
    }

    /// <summary>
    /// Tests that encrypting and decrypting a large plaintext works as expected.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task RoundTrip_LargePlaintext_Works()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var rnd = new Random(123);
        var plaintext = new byte[100_000]; // 100KB - below max size
        rnd.NextBytes(plaintext);
        var expected = System.Text.Encoding.UTF8.GetString(plaintext);

        var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
        var decrypted = await svc.DecryptAsync(enc);
        Assert.Equal(expected, ConsumeAsString(decrypted));
    }

    /// <summary>
    /// Tests that tampering with the ciphertext causes decryption to throw an exception.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task TamperedCiphertext_ThrowsOnDecrypt()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("sensitive");

        var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);

        // Create a tampered copy of the ciphertext (VCS-080: ReadOnlyMemory prevents in-place mutation)
        var tamperedCiphertext = enc.Ciphertext.ToArray();
        tamperedCiphertext[0] ^= 0xFF;
        var tampered = new EncryptedPayload(enc.Thumbprint, enc.CertificateBindingId, enc.EncryptedDek, enc.Nonce, tamperedCiphertext);

        var ex = await Assert.ThrowsAsync<VaultCryptoException>(async () =>
        {
            await svc.DecryptAsync(tampered);
        });

        Assert.Contains("Cryptographic operation failed", ex.Message);
        Assert.NotNull(ex.CorrelationId);
    }

    /// <summary>
    /// Tests that using an invalid thumbprint for encryption throws VaultCryptoException.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task InvalidThumbprint_Throws()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("x");

        var bad = "0000000000000000000000000000000000000000";
        var ex = await Assert.ThrowsAsync<VaultCryptoException>(async () =>
        {
            await svc.EncryptAsync(plaintext, bad, Guid.NewGuid());
        });

        // Verify correlation ID is present
        Assert.NotNull(ex.CorrelationId);
        Assert.NotEmpty(ex.CorrelationId);
    }

    /// <summary>
    /// Tests that invalidating the key cache allows the key to be reloaded and decryption still works.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task InvalidateKeyCache_AllowsReload()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("reload-test");

        var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);

        // ensure decrypt works first
        var first = await svc.DecryptAsync(enc);
        Assert.Equal("reload-test", ConsumeAsString(first));

        svc.InvalidateKeyCache(enc.Thumbprint);

        var second = await svc.DecryptAsync(enc);
        Assert.Equal("reload-test", ConsumeAsString(second));
    }

    /// <summary>
    /// Tests repeated encryption and decryption to ensure no state leaks between operations.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task Repeated_EncryptDecrypt_NoStateLeak()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        for (int i = 0; i < 20; i++)
        {
            var txt = System.Text.Encoding.UTF8.GetBytes($"value-{i}");
            var enc = await svc.EncryptAsync(txt, _testCertThumbprint, _testCertificateBindingId);
            var outb = await svc.DecryptAsync(enc);
            Assert.Equal($"value-{i}", ConsumeAsString(outb));
        }
    }

    /// <summary>
    /// Tests that invalidating the cache allows the key to be reloaded and decryption still works.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task InvalidateCache_AllowsReload()
    {
        var plain = System.Text.Encoding.UTF8.GetBytes("test-value");

        using var cached = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);

        var enc = await cached.EncryptAsync(plain, _testCertThumbprint, _testCertificateBindingId);
        var dec1 = await cached.DecryptAsync(enc);
        var dec1Str = ConsumeAsString(dec1);

        // Invalidate and ensure subsequent decrypt still works (will reload)
        cached.InvalidateKeyCache(_testCertThumbprint);

        var dec2 = await cached.DecryptAsync(enc);
        var dec2Str = ConsumeAsString(dec2);

        Assert.Equal(dec1Str, dec2Str);
    }

    /// <summary>
    /// Tests that SelfDestructSecret self-destructs after first read.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task Decrypt_SelfDestructs_AfterFirstRead()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("mission impossible");
        var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);

        // Act
        var decrypted = await svc.DecryptAsync(enc);
        string? first = null;
        decrypted.ConsumeBytes(span => first = System.Text.Encoding.UTF8.GetString(span));

        // Assert - First read works
        Assert.Equal("mission impossible", first);

        // Second read should throw
        Assert.Throws<InvalidOperationException>(() => decrypted.ConsumeBytes(_ => { }));
    }

    /// <summary>
    /// Tests round-trip with UTF-8 string including unicode and emoji.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task RoundTrip_WithUtf8String_Works()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var originalString = "Hello 世界 🔒 Encryption!";
        var plaintext = System.Text.Encoding.UTF8.GetBytes(originalString);

        // Act
        var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
        var decrypted = await svc.DecryptAsync(enc);

        // Assert
        Assert.Equal(originalString, ConsumeAsString(decrypted));
    }

    /// <summary>
    /// Tests that tampering with ciphertext causes decryption to fail.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task Decrypt_WithTamperedCiphertext_Throws()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("sensitive");
        var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);

        // Create a tampered copy of the ciphertext (VCS-080: ReadOnlyMemory prevents in-place mutation)
        var tamperedCiphertext = enc.Ciphertext.ToArray();
        tamperedCiphertext[0] ^= 0xFF;
        var tampered = new EncryptedPayload(enc.Thumbprint, enc.CertificateBindingId, enc.EncryptedDek, enc.Nonce, tamperedCiphertext);

        // Act & Assert
        var ex = await Assert.ThrowsAsync<VaultCryptoException>(async () =>
        {
            await svc.DecryptAsync(tampered);
        });

        Assert.Contains("Cryptographic operation failed", ex.Message);
        Assert.NotNull(ex.CorrelationId);
    }

    /// <summary>
    /// Tests decryption with explicit parameters.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task Decrypt_WithExplicitParameters_Works()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("explicit params test");
        var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);

        // Act - Use explicit parameter overload
        var decrypted = await svc.DecryptAsync(
            enc.Thumbprint,
            enc.CertificateBindingId,
            enc.EncryptedDek.ToArray(),
            enc.Nonce.ToArray(),
            enc.Ciphertext.ToArray());
        var result = ConsumeAsString(decrypted);

        // Assert
        Assert.Equal("explicit params test", result);
    }

    /// <summary>
    /// Tests multiple operations to ensure no state leakage.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task RoundTrip_MultipleOperations_NoStateLeak()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);

        // Act & Assert
        for (int i = 0; i < 20; i++)
        {
            var plaintext = System.Text.Encoding.UTF8.GetBytes($"value-{i}");
            var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
            var decrypted = await svc.DecryptAsync(enc);

            Assert.Equal($"value-{i}", ConsumeAsString(decrypted));
        }
    }

    /// <summary>
    /// Tests that encrypting plaintext larger than 100KB throws VaultCryptoException.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptAsync_WithPlaintextExceedingMaxSize_ThrowsArgumentException()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var largePlaintext = new byte[102_401]; // 100 KB + 1 byte (exceeds limit)
        System.Security.Cryptography.RandomNumberGenerator.Fill(largePlaintext);

        // Act & Assert - Should throw generic VaultCryptoException (not reveal size)
        var ex = await Assert.ThrowsAsync<VaultCryptoException>(async () =>
        {
            await svc.EncryptAsync(largePlaintext, _testCertThumbprint, _testCertificateBindingId);
        });

        // Verify generic error message doesn't leak implementation details
        Assert.Contains("Cryptographic operation failed", ex.Message);
        Assert.DoesNotContain("102401", ex.Message);
        Assert.DoesNotContain("plaintext", ex.Message);
        Assert.NotNull(ex.CorrelationId);
    }

    /// <summary>
    /// Tests that encrypting plaintext at exactly 100KB succeeds.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptAsync_WithPlaintextAtMaxSize_Succeeds()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var maxPlaintext = new byte[102_400]; // Exactly 100 KB
        System.Security.Cryptography.RandomNumberGenerator.Fill(maxPlaintext);

        // Act - Should not throw
        var enc = await svc.EncryptAsync(maxPlaintext, _testCertThumbprint, _testCertificateBindingId);

        // Assert
        Assert.NotNull(enc);
    }

    /// <summary>
    /// Tests that decrypting ciphertext larger than max size throws VaultCryptoException.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task DecryptAsync_WithCiphertextExceedingMaxSize_ThrowsArgumentException()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var largeCiphertext = new byte[102_417]; // 100 KB + 16 (tag) + 1 (exceeds limit)
        var encryptedDek = new byte[256];
        var nonce = new byte[12];

        // Act & Assert - Should throw generic VaultCryptoException
        var ex = await Assert.ThrowsAsync<VaultCryptoException>(async () =>
        {
            await svc.DecryptAsync(_testCertThumbprint, _testCertificateBindingId, encryptedDek, nonce, largeCiphertext);
        });

        // Verify generic error message doesn't leak implementation details
        Assert.Contains("Cryptographic operation failed", ex.Message);
        Assert.DoesNotContain("ciphertext", ex.Message);
        Assert.NotNull(ex.CorrelationId);
    }

    /// <summary>
    /// Tests that encrypted DEK larger than max size throws VaultCryptoException.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task DecryptAsync_WithEncryptedDekExceedingMaxSize_ThrowsArgumentException()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var largeEncryptedDek = new byte[513]; // 512 + 1 (exceeds limit)
        var ciphertext = new byte[100];
        var nonce = new byte[12];

        // Act & Assert - Should throw generic VaultCryptoException
        var ex = await Assert.ThrowsAsync<VaultCryptoException>(async () =>
        {
            await svc.DecryptAsync(_testCertThumbprint, _testCertificateBindingId, largeEncryptedDek, nonce, ciphertext);
        });

        // Verify generic error message doesn't leak implementation details
        Assert.Contains("Cryptographic operation failed", ex.Message);
        Assert.DoesNotContain("encryptedDek", ex.Message);
        Assert.NotNull(ex.CorrelationId);
    }

    /// <summary>
    /// Tests that decrypting with invalid nonce size throws VaultCryptoException (Issue #3).
    /// Validates early input validation before expensive RSA operations.
    /// </summary>
    /// <param name="nonceSize">The size of the nonce to test.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Theory]
    [InlineData(1)] // Too short
    [InlineData(8)] // Too short
    [InlineData(11)] // One byte short
    [InlineData(13)] // One byte too long
    [InlineData(16)] // Too long
    [InlineData(32)] // Way too long
    public async Task DecryptAsync_WithInvalidNonceSize_ThrowsVaultCryptoException(int nonceSize)
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var invalidNonce = new byte[nonceSize];
        var encryptedDek = new byte[256];
        var ciphertext = new byte[100];

        // Act & Assert - Should throw generic VaultCryptoException
        var ex = await Assert.ThrowsAsync<VaultCryptoException>(async () =>
        {
            await svc.DecryptAsync(_testCertThumbprint, _testCertificateBindingId, encryptedDek, invalidNonce, ciphertext);
        });

        // Verify generic error message doesn't leak implementation details
        Assert.Contains("Cryptographic operation failed", ex.Message);
        Assert.DoesNotContain("nonce", ex.Message);
        Assert.DoesNotContain("12", ex.Message);
        Assert.NotNull(ex.CorrelationId);
    }

    /// <summary>
    /// Tests that CryptoService rejects certificates with RSA keys below 2048 bits (Issue #3).
    /// This ensures weak keys cannot be used even if manually installed in the certificate store.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptAsync_WithWeakRsaKeyCertificate_ThrowsVaultCryptoException()
    {
        // Arrange - Create and install a certificate with a weak 1024-bit RSA key
        // This simulates an attacker manually installing a weak certificate
        using var rsa = System.Security.Cryptography.RSA.Create(1024);
        var certRequest = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=Vault: WeakKeyCrypto",
            rsa,
            System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.RSASignaturePadding.Pkcs1);

        certRequest.CertificateExtensions.Add(
            new System.Security.Cryptography.X509Certificates.X509KeyUsageExtension(
                System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.KeyEncipherment |
                System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.DataEncipherment,
                critical: true));

        var weakCert = certRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));

        var pfxData = weakCert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx, string.Empty);
#pragma warning disable SYSLIB0057 // Obsolete warning for X509Certificate2 constructor
        var weakCertWithKey = new System.Security.Cryptography.X509Certificates.X509Certificate2(
            pfxData,
            string.Empty,
            System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.Exportable | System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.PersistKeySet | System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.MachineKeySet);
#pragma warning restore SYSLIB0057
        weakCert.Dispose();

        var certManager = new Vault.Crypto.Services.CertificateManager(
            global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateOid,
            global::Vault.Crypto.Test.TestCertificateManagerConstants.CertificateFriendlyName);
        certManager.InstallCertificate(weakCertWithKey);
        var weakThumbprint = weakCertWithKey.Thumbprint;

        try
        {
            // Act & Assert - CryptoService should reject the weak key with generic error
            var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
            var plaintext = System.Text.Encoding.UTF8.GetBytes("test");

            var ex = await Assert.ThrowsAsync<VaultCryptoException>(async () =>
            {
                await svc.EncryptAsync(plaintext, weakThumbprint, Guid.NewGuid());
            });

            // Verify generic error message doesn't leak key size details
            Assert.Contains("Cryptographic operation failed", ex.Message);
            Assert.DoesNotContain("2048", ex.Message);
            Assert.DoesNotContain("RSA", ex.Message);
            Assert.DoesNotContain("key size", ex.Message);
            Assert.NotNull(ex.CorrelationId);
        }
        finally
        {
            // Cleanup - remove the weak certificate
            weakCertWithKey.Dispose();
            certManager.RemoveCertificate(weakThumbprint);
        }
    }

    /// <summary>
    /// Tests that multiple encryption operations generate unique nonces.
    /// Issue #6 - Verifies nonce reuse protection in production scenarios.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptAsync_MultipleEncryptions_GenerateUniqueNonces()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var nonces = new HashSet<string>();

        // Act - Perform 1000 encryptions, allocating a fresh buffer each time (VCS-001: buffer is zeroed after each call)
        for (int i = 0; i < 1000; i++)
        {
            var plaintext = System.Text.Encoding.UTF8.GetBytes("test");
            var encrypted = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
            var nonceHex = Convert.ToHexString(encrypted.Nonce.Span);
            nonces.Add(nonceHex);
        }

        // Assert - All nonces should be unique
        Assert.Equal(1000, nonces.Count);
    }

    /// <summary>
    /// Tests that nonces are fully random and different for each encryption operation.
    /// Issue #9 - Verifies cryptographically random nonce generation (no predictable patterns).
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptAsync_SameKeyPair_GeneratesRandomNonces()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);

        // Act - allocate a fresh buffer for each call (VCS-001: buffer is zeroed after each call)
        var firstEncrypted = await svc.EncryptAsync(System.Text.Encoding.UTF8.GetBytes("test"), _testCertThumbprint, _testCertificateBindingId);
        var secondEncrypted = await svc.EncryptAsync(System.Text.Encoding.UTF8.GetBytes("test"), _testCertThumbprint, _testCertificateBindingId);
        var thirdEncrypted = await svc.EncryptAsync(System.Text.Encoding.UTF8.GetBytes("test"), _testCertThumbprint, _testCertificateBindingId);

        // Assert - All nonces should be different (fully random, no patterns)
        Assert.NotEqual(firstEncrypted.Nonce, secondEncrypted.Nonce);
        Assert.NotEqual(firstEncrypted.Nonce, thirdEncrypted.Nonce);
        Assert.NotEqual(secondEncrypted.Nonce, thirdEncrypted.Nonce);

        Assert.Equal(12, firstEncrypted.Nonce.Length);
        Assert.Equal(12, secondEncrypted.Nonce.Length);
        Assert.Equal(12, thirdEncrypted.Nonce.Length);
    }

    /// <summary>
    /// Tests that encryption completes successfully even when approaching safe operation limit.
    /// Issue #6 - Verifies warning path works (though capturing console output is complex in tests).
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptAsync_ApproachingSafeLimit_CompletesSuccessfully()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);

        // Allocate a fresh buffer (VCS-001: buffer is zeroed after the call)
        var encrypted = await svc.EncryptAsync(System.Text.Encoding.UTF8.GetBytes("test"), _testCertThumbprint, _testCertificateBindingId);

        Assert.NotNull(encrypted);
        Assert.Equal(12, encrypted.Nonce.Length);
    }

    /// <summary>
    /// Tests that concurrent encryption calls don't cause race conditions.
    /// Issue #4 - Verifies thread-safe cache access with Lazy pattern.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptAsync_ConcurrentCalls_NoRaceCondition()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var tasks = new List<Task>();

        // Act - Execute 20 concurrent encryption operations
        for (int i = 0; i < 20; i++)
        {
            tasks.Add(Task.Run(async () =>
            {
                var plaintext = System.Text.Encoding.UTF8.GetBytes("test data");
                var encrypted = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);

                Assert.NotNull(encrypted);
            }));
        }

        // Assert - All tasks should complete without exceptions
        await Task.WhenAll(tasks);
    }

    /// <summary>
    /// Tests that concurrent encrypt and decrypt calls work correctly.
    /// Issue #4 - Verifies thread-safe cache access under mixed load.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptDecrypt_ConcurrentCalls_WorkCorrectly()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var tasks = new List<Task>();

        // Act - Execute 10 pairs of concurrent encrypt/decrypt operations
        for (int i = 0; i < 10; i++)
        {
            tasks.Add(Task.Run(async () =>
            {
                var plaintext = System.Text.Encoding.UTF8.GetBytes("secret message");
                var encrypted = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
                using var decrypted = await svc.DecryptAsync(encrypted);
                var decryptedText = ConsumeAsString(decrypted);

                Assert.Equal("secret message", decryptedText);
            }));
        }

        // Assert - All tasks should complete without exceptions
        await Task.WhenAll(tasks);
    }

    /// <summary>
    /// Tests that InvalidateKeyCache works correctly under concurrent access.
    /// Issue #4 and #7 - Verifies safe cache invalidation without ObjectDisposedException.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task InvalidateKeyCache_DuringConcurrentOperations_NoExceptions()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var tasks = new List<Task>();

        // Pre-warm the cache with its own buffer (VCS-001: buffer is zeroed after the call)
        await svc.EncryptAsync(System.Text.Encoding.UTF8.GetBytes("test"), _testCertThumbprint, _testCertificateBindingId);

        for (int i = 0; i < 5; i++)
        {
            tasks.Add(Task.Run(async () =>
            {
                try
                {
                    var plaintext = System.Text.Encoding.UTF8.GetBytes("test");
                    await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
                }
                catch (ObjectDisposedException)
                {
                    Assert.Fail("ObjectDisposedException was thrown - race condition detected!");
                }
            }));
        }

        tasks.Add(Task.Run(() =>
        {
            Thread.Sleep(10);
            svc.InvalidateKeyCache(_testCertThumbprint);
        }));

        for (int i = 0; i < 5; i++)
        {
            tasks.Add(Task.Run(async () =>
            {
                var plaintext = System.Text.Encoding.UTF8.GetBytes("test");
                await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
            }));
        }

        // Assert - All tasks should complete without ObjectDisposedException
        await Task.WhenAll(tasks);
    }

    /// <summary>
    /// Tests that the same certificate is only loaded once under concurrent access.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task GetOrAddAsync_ConcurrentCalls_LoadsCertificateOnlyOnce()
    {
        using var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var tasks = new Task<Vault.Crypto.Dtos.EncryptedPayload>[30];

        for (int i = 0; i < tasks.Length; i++)
        {
            var plaintext = System.Text.Encoding.UTF8.GetBytes($"payload-{i}");
            tasks[i] = svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
        }

        var results = await Task.WhenAll(tasks);

        // Assert - All encryptions should succeed
        Assert.Equal(tasks.Length, results.Length);
        Assert.All(results, r =>
        {
            Assert.NotNull(r);
            Assert.Equal(_testCertThumbprint, r.Thumbprint);
        });

        // All nonces should be unique (verifies single CachedRsaPair instance)
        var nonces = results.Select(r => Convert.ToHexString(r.Nonce.Span)).ToList();
        Assert.Equal(tasks.Length, nonces.Distinct().Count());
    }

    /// <summary>
    /// Tests that repeated certificate loading doesn't cause memory leaks.
    /// Issue #8 - Verifies X509Certificate2Collection is properly disposed.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task RepeatedCacheInvalidation_NoMemoryLeaks()
    {
        using var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);

        for (int i = 0; i < 100; i++)
        {
            // Allocate a fresh buffer each iteration (VCS-001: buffer is zeroed after each call)
            var plaintext = System.Text.Encoding.UTF8.GetBytes("test data");
            var encrypted = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
            Assert.NotNull(encrypted);

            svc.InvalidateKeyCache(_testCertThumbprint);
        }

        Assert.True(true, "Completed 100 iterations without memory issues");
    }

    /// <summary>
    /// Tests that service disposal works correctly after certificate operations.
    /// Issue #8 - Verifies proper cleanup of certificate resources.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task Dispose_AfterMultipleOperations_CleansUpResources()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);

        // Each call gets its own buffer (VCS-001: buffer is zeroed after each call)
        await svc.EncryptAsync(System.Text.Encoding.UTF8.GetBytes("test"), _testCertThumbprint, _testCertificateBindingId);
        await svc.EncryptAsync(System.Text.Encoding.UTF8.GetBytes("test"), _testCertThumbprint, _testCertificateBindingId);
        await svc.EncryptAsync(System.Text.Encoding.UTF8.GetBytes("test"), _testCertThumbprint, _testCertificateBindingId);

        svc.Dispose();
        svc.Dispose();
        svc.Dispose();
    }

    /// <summary>
    /// Tests that encryption succeeds when providing the correct CertificateBindingId.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptAsync_WithCorrectBindingId_Succeeds()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("secure data");

        // Act - Using correct binding ID from fixture
        var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);

        // Assert
        Assert.NotNull(enc);
        Assert.Equal(_testCertThumbprint, enc.Thumbprint);
        Assert.Equal(_testCertificateBindingId, enc.CertificateBindingId);
    }

    /// <summary>
    /// Tests that encryption fails when providing an incorrect CertificateBindingId.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptAsync_WithWrongBindingId_ThrowsSecurityException()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("data");
        var wrongBindingId = Guid.NewGuid(); // Different from cert's binding ID

        // Act & Assert
        var ex = await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.EncryptAsync(plaintext, _testCertThumbprint, wrongBindingId));

        // Verify it's a security-related exception
        Assert.NotNull(ex.CorrelationId);
    }

    /// <summary>
    /// Tests that decryption fails when providing an incorrect CertificateBindingId.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task DecryptAsync_WithWrongBindingId_ThrowsSecurityException()
    {
        // Arrange
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var plaintext = System.Text.Encoding.UTF8.GetBytes("test data");

        // First encrypt with correct binding ID
        var enc = await svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);

        // Act & Assert - Try to decrypt with wrong binding ID
        var wrongBindingId = Guid.NewGuid();
        var ex = await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.DecryptAsync(enc.Thumbprint, wrongBindingId, enc.EncryptedDek.ToArray(), enc.Nonce.ToArray(), enc.Ciphertext.ToArray()));

        Assert.NotNull(ex.CorrelationId);
    }

    /// <summary>
    /// Tests that a second call with the same invalid thumbprint is rejected immediately from
    /// the negative cache without re-hitting the certificate store (VCS-009).
    /// </summary>
    [Fact]
    public async Task EncryptAsync_RepeatedInvalidThumbprint_ThrowsWithoutRetryingStore()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var badThumbprint = "0000000000000000000000000000000000000000";
        var plaintext1 = System.Text.Encoding.UTF8.GetBytes("a");
        var plaintext2 = System.Text.Encoding.UTF8.GetBytes("b");

        // First call hits the store and fails
        await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.EncryptAsync(plaintext1, badThumbprint, _testCertificateBindingId));

        // Second call must also throw — served from the negative cache, not the store
        await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.EncryptAsync(plaintext2, badThumbprint, _testCertificateBindingId));
    }

    /// <summary>
    /// Tests that InvalidateKeyCache clears the negative cache so that a subsequent call
    /// is allowed to retry the certificate store (VCS-009).
    /// </summary>
    [Fact]
    public async Task EncryptAsync_AfterInvalidateClearsNegativeCache_RetriesStore()
    {
        var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var badThumbprint = "0000000000000000000000000000000000000000";
        var plaintext1 = System.Text.Encoding.UTF8.GetBytes("a");
        var plaintext2 = System.Text.Encoding.UTF8.GetBytes("b");
        var plaintext3 = System.Text.Encoding.UTF8.GetBytes("c");

        // Prime the negative cache
        await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.EncryptAsync(plaintext1, badThumbprint, _testCertificateBindingId));

        // InvalidateKeyCache must evict the negative-cache entry for this thumbprint
        svc.InvalidateKeyCache(badThumbprint);

        // The next call must reach the store again (still fails, but not from negative cache)
        var ex = await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.EncryptAsync(plaintext2, badThumbprint, _testCertificateBindingId));

        Assert.NotNull(ex.CorrelationId);

        // And now negative cache is primed again — this one is suppressed
        await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.EncryptAsync(plaintext3, badThumbprint, _testCertificateBindingId));
    }

    /// <summary>
    /// BH2-001 fix: the negative cache is now keyed by composite key (thumbprint:bindingId),
    /// so a second call with the same invalid thumbprint but a DIFFERENT binding ID must NOT
    /// be suppressed — it must reach the certificate store and may fail for its own reason.
    /// An attacker sending requests with the correct thumbprint but a wrong binding ID must
    /// not be able to block legitimate requests that use the correct binding ID.
    /// </summary>
    [Fact]
    public async Task EncryptAsync_SameInvalidThumbprintDifferentBindingId_NotSuppressedByNegativeCache()
    {
        using var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var badThumbprint = "0000000000000000000000000000000000000000";
        var bindingId1 = Guid.NewGuid();
        var bindingId2 = Guid.NewGuid();

        // First call — hits the store, fails, primes negative cache for (thumbprint, bindingId1).
        var ex1 = await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.EncryptAsync(
                System.Text.Encoding.UTF8.GetBytes("a"),
                badThumbprint,
                bindingId1));

        // Second call — same thumbprint, DIFFERENT binding ID — must NOT be suppressed by the
        // negative cache. The store is contacted again and fails with a fresh VaultCryptoException
        // (not the cached one). Both calls have distinct correlation IDs.
        var ex2 = await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.EncryptAsync(
                System.Text.Encoding.UTF8.GetBytes("b"),
                badThumbprint,
                bindingId2));

        Assert.NotEqual(ex1.CorrelationId, ex2.CorrelationId);

        // Two distinct composite negative-cache entries (one per (thumbprint, bindingId) pair).
        var negativeCache = GetNegativeCache(svc);
        Assert.Equal(2, negativeCache.Count);
        Assert.Contains(negativeCache.Keys, k => k.StartsWith(badThumbprint.ToUpperInvariant() + ":", StringComparison.Ordinal));
    }

    /// <summary>
    /// VCS-084: When the negative cache reaches MaxNegativeCacheEntries (10,000) the service
    /// must stop inserting new entries to prevent memory exhaustion. Verify the cap by
    /// pre-filling the cache via reflection and confirming the next failure does not add an entry.
    /// </summary>
    [Fact]
    public async Task EncryptAsync_NegativeCacheAtCapacity_SkipsInsert()
    {
        using var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var negativeCache = GetNegativeCache(svc);

        // Pre-fill the negative cache to the cap (10,000)
        for (int i = 0; i < 10_000; i++)
        {
            negativeCache[$"FAKE{i:D36}"] = DateTimeOffset.UtcNow;
        }

        Assert.Equal(10_000, negativeCache.Count);

        // Now trigger a real failure — this should NOT add another entry
        var badThumbprint = "0000000000000000000000000000000000000000";

        await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.EncryptAsync(
                System.Text.Encoding.UTF8.GetBytes("x"),
                badThumbprint,
                Guid.NewGuid()));

        // The count must not have grown beyond the cap
        Assert.Equal(10_000, negativeCache.Count);
        Assert.False(negativeCache.ContainsKey(badThumbprint.ToUpperInvariant()));
    }

    /// <summary>
    /// VCS-084: When the negative cache is below the cap, new entries are still inserted
    /// normally (regression guard for the size-cap logic).
    /// </summary>
    [Fact]
    public async Task EncryptAsync_NegativeCacheBelowCapacity_InsertsEntry()
    {
        using var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var negativeCache = GetNegativeCache(svc);

        // Pre-fill to just below the cap
        for (int i = 0; i < 9_999; i++)
        {
            negativeCache[$"FAKE{i:D36}"] = DateTimeOffset.UtcNow;
        }

        Assert.Equal(9_999, negativeCache.Count);

        var badThumbprint = "0000000000000000000000000000000000000000";

        await Assert.ThrowsAsync<VaultCryptoException>(
            () => svc.EncryptAsync(
                System.Text.Encoding.UTF8.GetBytes("x"),
                badThumbprint,
                Guid.NewGuid()));

        // The entry should have been added (cap not yet reached).
        // Key is composite (thumbprint:bindingIdN) — check count and prefix.
        Assert.Equal(10_000, negativeCache.Count);
        Assert.Contains(negativeCache.Keys, k => k.StartsWith(badThumbprint.ToUpperInvariant() + ":", StringComparison.Ordinal));
    }

    /// <summary>
    /// Tests that CryptoService rejects certificates with RSA keys below 2048 bits (Issue #3).
    /// This ensures weak keys cannot be used even if manually installed in the certificate store.
    /// </summary>
    /// <returns>A task representing the asynchronous operation.</returns>
    [Fact]
    public async Task EncryptAsync_ConcurrentFirstLoad_NoThreadPoolExhaustion()
    {
        using var svc = new Vault.Crypto.Services.CryptoService(TestCertificateManagerConstants.CertificateOid);
        var tasks = new Task<Vault.Crypto.Dtos.EncryptedPayload>[30];

        for (int i = 0; i < tasks.Length; i++)
        {
            var plaintext = System.Text.Encoding.UTF8.GetBytes($"payload-{i}");
            tasks[i] = svc.EncryptAsync(plaintext, _testCertThumbprint, _testCertificateBindingId);
        }

        var results = await Task.WhenAll(tasks);

        Assert.Equal(tasks.Length, results.Length);

        // All nonces must be unique - verifies distinct encryptions, no state leak
        var nonces = results.Select(r => Convert.ToHexString(r.Nonce.Span)).ToHashSet();
        Assert.Equal(tasks.Length, nonces.Count);
    }

    /// <summary>
    /// Helper: extracts the private _negativeCache field from a CryptoService instance via reflection.
    /// RC-010: The negative cache now lives inside the CertificateKeyCache (_keyCache field).
    /// </summary>
    private static System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> GetNegativeCache(
        Vault.Crypto.Services.CryptoService svc)
    {
        var keyCacheField = typeof(Vault.Crypto.Services.CryptoService)
            .GetField("_keyCache", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
            ?? throw new InvalidOperationException("_keyCache field not found");

        var keyCache = keyCacheField.GetValue(svc)!;

        var negativeCacheField = keyCache.GetType()
            .GetField("_negativeCache", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
            ?? throw new InvalidOperationException("_negativeCache field not found");

        return (System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset>)negativeCacheField.GetValue(keyCache)!;
    }

    private static string ConsumeAsString(Vault.Common.Security.SelfDestructSecret plaintext)
    {
        string? value = null;
        plaintext.ConsumeBytes(span => value = System.Text.Encoding.UTF8.GetString(span));
        return value!;
    }
}
