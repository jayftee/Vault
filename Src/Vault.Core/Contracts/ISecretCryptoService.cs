using Vault.Common.Security;
using Vault.Core.Models;

namespace Vault.Core.Contracts;

public interface ISecretCryptoService
{
    Task<EncryptedSecretMaterial> EncryptAsync(string plaintext, string thumbprint, Guid certificateBindingId, CancellationToken cancellationToken = default);

    Task<SelfDestructSecret> DecryptAsync(string thumbprint, Guid certificateBindingId, byte[] encryptedDek, byte[] nonce, byte[] ciphertext, CancellationToken cancellationToken = default);
}
