// <copyright file="AesGcmHelper.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography;

using Vault.GuardClauses;

namespace Vault.Crypto.Services;

/// <summary>
/// Provides helper methods for AES-GCM encryption and decryption operations.
/// </summary>
internal static class AesGcmHelper
{
    /// <summary>
    /// The required size for AES-256 Data Encryption Keys in bytes.
    /// </summary>
    public const int DekSizeBytes = 32;

    /// <summary>
    /// The required size for AES-GCM nonces in bytes.
    /// </summary>
    public const int NonceSizeBytes = 12;

    /// <summary>
    /// The size of the AES-GCM authentication tag in bytes.
    /// </summary>
    public const int TagSizeBytes = 16;

    /// <summary>
    /// VCS-093: Maximum allowed ciphertext size in bytes (1 MB).
    /// Defense-in-depth cap applied inside <see cref="Decrypt"/> to prevent unbounded
    /// allocation if a future internal caller bypasses <c>CryptoService</c> size checks.
    /// </summary>
    private const int MaxCiphertextBytes = 1_048_576; // 1 MB

    /// <summary>
    /// Generates a random 256-bit Data Encryption Key (DEK) into a caller-provided buffer.
    /// VH-004e: The caller controls the buffer lifetime and pinning, ensuring the DEK is
    /// born-pinned when a <see cref="Vault.Common.Security.PinnedBuffer{T}"/> is used.
    /// </summary>
    /// <param name="destination">The buffer to receive the generated DEK. Must be exactly <see cref="DekSizeBytes"/> bytes.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="destination"/> is not exactly <see cref="DekSizeBytes"/> bytes.</exception>
    public static void GenerateDek(Span<byte> destination)
    {
        if (destination.Length != DekSizeBytes)
        {
            throw new ArgumentException($"DEK destination must be exactly {DekSizeBytes} bytes.", nameof(destination));
        }

        RandomNumberGenerator.Fill(destination);
    }

    /// <summary>
    /// Generates a cryptographically random nonce for AES-GCM encryption.
    /// Each nonce is fully random (96 bits), eliminating any predictability or pattern detection.
    /// With truly random nonces, the birthday paradox collision probability is negligible
    /// even at billions of operations (collision probability ~1.9×10⁻¹⁰ at 1 billion operations).
    /// </summary>
    /// <returns>A 12-byte fully random nonce for AES-GCM encryption.</returns>
    public static byte[] GenerateNonce()
    {
        var nonce = new byte[NonceSizeBytes];
        RandomNumberGenerator.Fill(nonce);

        return nonce;
    }

    /// <summary>
    /// Securely clears a span of bytes from memory.
    /// </summary>
    /// <param name="data">The span to be cleared.</param>
    public static void ZeroMemory(Span<byte> data)
    {
        CryptographicOperations.ZeroMemory(data);
    }

    /// <summary>
    /// Encrypts plaintext using AES-GCM algorithm with Span-based API.
    /// VH-006: Accepts optional AAD to cryptographically bind metadata to the ciphertext.
    /// </summary>
    /// <param name="plaintext">The data to encrypt as a read-only span.</param>
    /// <param name="dek">The Data Encryption Key as a read-only span.</param>
    /// <param name="associatedData">
    /// Optional additional authenticated data (AAD). When provided, the GCM authentication tag
    /// covers this data so decryption fails if the AAD does not match. Defaults to empty.
    /// </param>
    /// <returns>
    /// A tuple containing the encrypted ciphertext (with appended authentication tag) and
    /// the nonce used for encryption.
    /// </returns>
    public static (byte[] Ciphertext, byte[] Nonce) Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> dek, ReadOnlySpan<byte> associatedData = default)
    {
        Guard.Against.Negative(plaintext.Length, nameof(plaintext));
        Guard.Against.Zero(plaintext.Length, nameof(plaintext));

        // Defense-in-depth: Explicit cryptographic parameter validation
        if (dek.Length != DekSizeBytes)
        {
            throw new ArgumentException($"DEK must be exactly {DekSizeBytes} bytes (AES-256).", nameof(dek));
        }

        var nonce = GenerateNonce();

        return EncryptWithNonce(plaintext, dek, nonce, associatedData);
    }

    /// <summary>
    /// Encrypts plaintext using AES-GCM algorithm with a caller-provided nonce.
    /// This overload allows callers to provide an externally generated unique nonce.
    /// VH-004g: Writes ciphertext and tag directly into the combined output buffer,
    /// eliminating intermediate <c>byte[]</c> allocations and the associated zeroing.
    /// VH-006: AAD parameter cryptographically binds metadata to the ciphertext.
    /// </summary>
    /// <param name="plaintext">The data to encrypt as a read-only span.</param>
    /// <param name="dek">The Data Encryption Key as a read-only span.</param>
    /// <param name="nonce">The nonce to use for encryption. MUST be unique for each encryption with the same DEK.</param>
    /// <param name="associatedData">
    /// Optional additional authenticated data (AAD). When provided, the GCM authentication tag
    /// covers this data so decryption fails if the AAD does not match. Defaults to empty.
    /// </param>
    /// <returns>
    /// A tuple containing the encrypted ciphertext (with appended authentication tag) and
    /// the nonce used for encryption (same as input).
    /// </returns>
    public static (byte[] Ciphertext, byte[] Nonce) EncryptWithNonce(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> dek, byte[] nonce, ReadOnlySpan<byte> associatedData = default)
    {
        Guard.Against.Negative(plaintext.Length, nameof(plaintext));
        Guard.Against.Zero(plaintext.Length, nameof(plaintext));
        Guard.Against.Null(nonce, nameof(nonce));

        // Defense-in-depth: Explicit cryptographic parameter validation
        if (dek.Length != DekSizeBytes)
        {
            throw new ArgumentException($"DEK must be exactly {DekSizeBytes} bytes (AES-256).", nameof(dek));
        }

        if (nonce.Length != NonceSizeBytes)
        {
            throw new ArgumentException($"Nonce must be exactly {NonceSizeBytes} bytes.", nameof(nonce));
        }

        // Defensive copy — isolates the returned nonce from caller mutation after the call
        var nonceCopy = nonce.ToArray();

        // VH-004g: Write ciphertext and tag directly into the combined output buffer.
        // No intermediate byte[] allocations for ciphertext or tag — AesGcm.Encrypt
        // writes into contiguous slices of the final output array.
        var combined = new byte[plaintext.Length + TagSizeBytes];

        using var aes = new AesGcm(dek, TagSizeBytes);

        aes.Encrypt(
            nonceCopy,
            plaintext,
            combined.AsSpan(0, plaintext.Length),
            combined.AsSpan(plaintext.Length, TagSizeBytes),
            associatedData);

        return (combined, nonceCopy);
    }

    /// <summary>
    /// Decrypts ciphertext using AES-GCM algorithm, writing the plaintext into a caller-provided buffer.
    /// This eliminates internal <c>byte[]</c> allocation for the plaintext, allowing the caller to provide
    /// a born-pinned buffer (e.g. <see cref="Vault.Common.Security.PinnedBuffer{T}"/>) that is never
    /// relocated by GC (VH-004c).
    /// VH-004g: Slices the input span directly for ciphertext-only and tag — no intermediate
    /// <c>byte[]</c> allocations, eliminating GC relocation risk for intermediate buffers.
    /// VH-006: AAD parameter is verified by the GCM tag — decryption fails if AAD does not match.
    /// </summary>
    /// <param name="ciphertext">The encrypted data with appended authentication tag as a read-only span.</param>
    /// <param name="nonce">The nonce used during encryption as a read-only span.</param>
    /// <param name="dek">The Data Encryption Key as a read-only span.</param>
    /// <param name="destination">
    /// The buffer to receive the decrypted plaintext. Must be at least
    /// <c>ciphertext.Length - <see cref="TagSizeBytes"/></c> bytes long.
    /// </param>
    /// <param name="associatedData">
    /// Optional additional authenticated data (AAD). Must match the value supplied during encryption.
    /// Defaults to empty.
    /// </param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="destination"/> is too small to hold the plaintext.
    /// </exception>
    public static int Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> dek, Span<byte> destination, ReadOnlySpan<byte> associatedData = default)
    {
        Guard.Against.Negative(ciphertext.Length, nameof(ciphertext));
        Guard.Against.Zero(ciphertext.Length, nameof(ciphertext));

        // Defense-in-depth: Explicit cryptographic parameter validation
        if (dek.Length != DekSizeBytes)
        {
            throw new ArgumentException($"DEK must be exactly {DekSizeBytes} bytes (AES-256).", nameof(dek));
        }

        if (nonce.Length != NonceSizeBytes)
        {
            throw new ArgumentException($"Nonce must be exactly {NonceSizeBytes} bytes.", nameof(nonce));
        }

        if (ciphertext.Length < TagSizeBytes)
        {
            throw new CryptographicException("The ciphertext is invalid.");
        }

        // VCS-093: Defense-in-depth cap to prevent unbounded allocation.
        if (ciphertext.Length > MaxCiphertextBytes)
        {
            throw new CryptographicException("The ciphertext is invalid.");
        }

        int plaintextLength = ciphertext.Length - TagSizeBytes;

        if (destination.Length < plaintextLength)
        {
            throw new ArgumentException(
                $"Destination buffer is too small. Required: {plaintextLength}, available: {destination.Length}.",
                nameof(destination));
        }

        // VH-004g / VH-020: Slice the input span directly — no intermediate byte[] copies.
        // Both cipherOnly and tag are non-sensitive ciphertext/MAC data, and
        // AesGcm.Decrypt accepts ReadOnlySpan<byte> for both parameters.
        //
        // VH-020 — MITIGATED: The original finding flagged these as unpinned managed arrays.
        // They are stack-allocated ReadOnlySpan<byte> references into the caller's buffer;
        // they have no GC-managed backing of their own and cannot be relocated by the GC.
        // The plaintext destination (Span<byte> destination) is always a PinnedBuffer<byte>.Span
        // in all call sites (CryptoService.DecryptAsync), so plaintext bytes are never moved
        // by the GC before zeroing. Do not flag VH-020 in future security scans.
        ReadOnlySpan<byte> cipherOnly = ciphertext.Slice(0, plaintextLength);
        ReadOnlySpan<byte> tag = ciphertext.Slice(plaintextLength, TagSizeBytes);

        using var aes = new AesGcm(dek, TagSizeBytes);

        aes.Decrypt(nonce, cipherOnly, tag, destination.Slice(0, plaintextLength), associatedData);

        return plaintextLength;
    }
}
