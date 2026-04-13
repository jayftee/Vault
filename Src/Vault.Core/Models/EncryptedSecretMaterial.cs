namespace Vault.Core.Models;

public sealed record EncryptedSecretMaterial(
    byte[] Ciphertext,
    byte[] Nonce,
    byte[] EncryptedDek);
