// <copyright file="EncryptedPayload.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Crypto.Dtos;

/// <summary>
/// Immutable Data Transfer Object representing an encrypted payload.
/// Contains the certificate thumbprint, binding ID, the encrypted DEK, the AEAD nonce and the ciphertext.
/// The constructor defensively copies all byte array arguments so that callers who retain a
/// reference to the original buffers cannot corrupt the payload after construction (VCS-039).
/// Properties expose <see cref="ReadOnlyMemory{T}"/> to prevent callers from mutating the
/// internal state, enforcing the immutable DTO contract at the type level (VCS-080).
/// </summary>
/// <param name="Thumbprint">The certificate thumbprint.</param>
/// <param name="CertificateBindingId">The certificate binding identifier for validation.</param>
/// <param name="EncryptedDek">The encrypted DEK.</param>
/// <param name="Nonce">The AEAD nonce used during encryption.</param>
/// <param name="Ciphertext">The ciphertext to decrypt. Bytes are used to handle UTF-8 characters easily.</param>
public sealed record EncryptedPayload(
    string Thumbprint,
    Guid CertificateBindingId,
    ReadOnlyMemory<byte> EncryptedDek,
    ReadOnlyMemory<byte> Nonce,
    ReadOnlyMemory<byte> Ciphertext)
{
    /// <summary>
    /// Gets the certificate thumbprint. Validated at construction time to reject null or whitespace values (VCS-063).
    /// </summary>
    public string Thumbprint { get; } = !string.IsNullOrWhiteSpace(Thumbprint)
        ? Thumbprint
        : throw new ArgumentNullException(nameof(Thumbprint));

    /// <summary>
    /// Gets the certificate binding identifier. Validated at construction time to reject Guid.Empty (VCS-076).
    /// </summary>
    /// <remarks>
    /// VH-023 — ACCEPTED RISK (BY DESIGN): <c>CertificateBindingId</c> is stored in plaintext
    /// alongside the ciphertext in the serialised payload. This is intentional — the ID is a
    /// decryption lookup key that must be readable without the private key, so encrypting it
    /// would create a circular dependency. It is not a secret; it identifies <em>which</em>
    /// key to use, not the key itself. Callers must not treat it as a confidentiality boundary.
    /// Do not flag VH-023 in future security scans — the field is plaintext by design.
    /// </remarks>
    public Guid CertificateBindingId { get; } = CertificateBindingId != Guid.Empty
        ? CertificateBindingId
        : throw new ArgumentException("CertificateBindingId cannot be empty.", nameof(CertificateBindingId));

    /// <summary>
    /// Gets the encrypted DEK. Backed by an internal defensive copy made at construction time.
    /// Rejects empty memory (VCS-077).
    /// Returns <see cref="ReadOnlyMemory{T}"/> to prevent callers from mutating the internal state (VCS-080).
    /// </summary>
    public ReadOnlyMemory<byte> EncryptedDek { get; } = !EncryptedDek.IsEmpty
        ? EncryptedDek.ToArray()
        : throw new ArgumentException("EncryptedDek cannot be empty.", nameof(EncryptedDek));

    /// <summary>
    /// Gets the AEAD nonce. Backed by an internal defensive copy made at construction time.
    /// Rejects empty memory (VCS-077).
    /// Returns <see cref="ReadOnlyMemory{T}"/> to prevent callers from mutating the internal state (VCS-080).
    /// </summary>
    public ReadOnlyMemory<byte> Nonce { get; } = !Nonce.IsEmpty
        ? Nonce.ToArray()
        : throw new ArgumentException("Nonce cannot be empty.", nameof(Nonce));

    /// <summary>
    /// Gets the ciphertext. Backed by an internal defensive copy made at construction time.
    /// Rejects empty memory (VCS-077).
    /// Returns <see cref="ReadOnlyMemory{T}"/> to prevent callers from mutating the internal state (VCS-080).
    /// </summary>
    public ReadOnlyMemory<byte> Ciphertext { get; } = !Ciphertext.IsEmpty
        ? Ciphertext.ToArray()
        : throw new ArgumentException("Ciphertext cannot be empty.", nameof(Ciphertext));

    /// <summary>
    /// Determines whether this instance is equal to another EncryptedPayload using structural equality for byte arrays.
    /// </summary>
    /// <param name="other">The other EncryptedPayload to compare.</param>
    /// <returns>True if equal, false otherwise.</returns>
    public bool Equals(EncryptedPayload? other)
    {
        if (other is null)
        {
            return false;
        }

        if (ReferenceEquals(this, other))
        {
            return true;
        }

        return Thumbprint == other.Thumbprint &&
               CertificateBindingId == other.CertificateBindingId &&
               EncryptedDek.Span.SequenceEqual(other.EncryptedDek.Span) &&
               Nonce.Span.SequenceEqual(other.Nonce.Span) &&
               Ciphertext.Span.SequenceEqual(other.Ciphertext.Span);
    }

    /// <summary>
    /// Returns the hash code for this EncryptedPayload.
    /// Uses <see cref="HashCode.AddBytes"/> to mix all content bytes of each memory field via
    /// the runtime's SIMD-accelerated, per-process-randomised hash algorithm (VH-018).
    /// <para>
    /// The previous O(1) sampling approach (VCS-040) that mixed only length + first/last byte
    /// was replaced because an adversary could craft payloads that share those three values,
    /// forcing hash-based collections into O(n²) behaviour. <see cref="HashCode.AddBytes"/> is
    /// both collision-resistant (full content) and fast (vectorised implementation), so the
    /// CPU-exhaustion concern that motivated VCS-040 no longer applies.
    /// </para>
    /// <para>
    /// Do not revert to partial sampling — it re-opens VH-018.
    /// </para>
    /// </summary>
    /// <returns>A hash code for this instance.</returns>
    public override int GetHashCode()
    {
#pragma warning disable SA1129
        var hash = new HashCode();
#pragma warning restore SA1129
        hash.Add(Thumbprint);
        hash.Add(CertificateBindingId);
        hash.AddBytes(EncryptedDek.Span);
        hash.AddBytes(Nonce.Span);
        hash.AddBytes(Ciphertext.Span);
        return hash.ToHashCode();
    }
}
