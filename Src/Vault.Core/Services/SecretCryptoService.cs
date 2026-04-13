using System.Text;

using Vault.Common.Security;
using Vault.Core.Contracts;
using Vault.Core.Models;
using Vault.Crypto.Interfaces;

namespace Vault.Core.Services;

public sealed class SecretCryptoService(ICryptoService cryptoService) : ISecretCryptoService
{
    public async Task<EncryptedSecretMaterial> EncryptAsync(string plaintext, string thumbprint, Guid certificateBindingId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(plaintext);
        ArgumentException.ThrowIfNullOrWhiteSpace(thumbprint);

        var plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
        var payload = await cryptoService.EncryptAsync(plaintextBytes, thumbprint, certificateBindingId, cancellationToken).ConfigureAwait(false);

        return new EncryptedSecretMaterial(payload.Ciphertext.ToArray(), payload.Nonce.ToArray(), payload.EncryptedDek.ToArray());
    }

    public async Task<SelfDestructSecret> DecryptAsync(string thumbprint, Guid certificateBindingId, byte[] encryptedDek, byte[] nonce, byte[] ciphertext, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(thumbprint);
        ArgumentNullException.ThrowIfNull(encryptedDek);
        ArgumentNullException.ThrowIfNull(nonce);
        ArgumentNullException.ThrowIfNull(ciphertext);

        return await cryptoService
            .DecryptAsync(thumbprint, certificateBindingId, encryptedDek, nonce, ciphertext, cancellationToken)
            .ConfigureAwait(false);
    }
}
