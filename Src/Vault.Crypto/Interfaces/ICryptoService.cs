// <copyright file="ICryptoService.cs" company="Acme">
//     Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Common.Security;
using Vault.Crypto.Dtos;

namespace Vault.Crypto.Interfaces;

/// <summary>
/// Provides cryptographic operations for encrypting and decrypting data using certificate-based keys.
/// </summary>
public interface ICryptoService : IDisposable, IAsyncDisposable
{
    /// <summary>
    /// Decrypts an <see cref="EncryptedPayload"/> and returns a self-destructing secret.
    /// The returned <see cref="SelfDestructSecret"/> will automatically zero memory after first read.
    /// </summary>
    /// <param name="payload">The encrypted payload to decrypt.</param>
    /// <param name="cancellationToken">Optional cancellation token to cancel the operation.</param>
    /// <returns>A <see cref="SelfDestructSecret"/> that self-destructs after reading.</returns>
    Task<SelfDestructSecret> DecryptAsync(EncryptedPayload payload, CancellationToken cancellationToken = default);

    /// <summary>
    /// Decrypts the supplied ciphertext by decrypting the DEK using the key contained in a certificate
    /// identified by <paramref name="thumbprint"/>.
    /// The returned <see cref="SelfDestructSecret"/> will automatically zero memory after first read.
    /// </summary>
    /// <param name="thumbprint">The certificate thumbprint.</param>
    /// <param name="certificateBindingId">The certificate binding identifier that must match the certificate's embedded binding ID.</param>
    /// <param name="encryptedDek">The encrypted DEK.</param>
    /// <param name="nonce">The AEAD nonce used during encryption.</param>
    /// <param name="ciphertext">The ciphertext to decrypt.</param>
    /// <param name="cancellationToken">Optional cancellation token to cancel the operation.</param>
    /// <returns>A <see cref="SelfDestructSecret"/> that self-destructs after reading.</returns>
    Task<SelfDestructSecret> DecryptAsync(string thumbprint, Guid certificateBindingId, byte[] encryptedDek, byte[] nonce, byte[] ciphertext, CancellationToken cancellationToken = default);

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> using the key contained in a certificate
    /// identified by <paramref name="thumbprint"/>.
    /// WARNING: This method takes ownership of the <paramref name="plaintext"/> buffer.
    /// The buffer is zeroed from memory immediately after encryption regardless of success or failure.
    /// Callers must not read from the array after this method returns.
    /// </summary>
    /// <param name="plaintext">Plaintext bytes to encrypt. The buffer will be zeroed after use.</param>
    /// <param name="thumbprint">The certificate thumbprint.</param>
    /// <param name="certificateBindingId">The certificate binding identifier that must match the certificate's embedded binding ID.</param>
    /// <param name="cancellationToken">Optional cancellation token to cancel the operation.</param>
    /// <returns>
    /// An <see cref="EncryptedPayload"/> containing the ciphertext, nonce, encrypted DEK and thumbprint.
    /// </returns>
    Task<EncryptedPayload> EncryptAsync(byte[] plaintext, string thumbprint, Guid certificateBindingId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Remove any cached RSA key pairs for the supplied certificate <paramref name="thumbprint"/>.
    /// </summary>
    /// <param name="thumbprint">The certificate thumbprint.</param>
    void InvalidateKeyCache(string thumbprint);
}
