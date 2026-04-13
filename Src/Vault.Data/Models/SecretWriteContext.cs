// <copyright file="SecretWriteContext.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Data.Models;

/// <summary>
/// Flat projection returned by the vault-key LEFT JOIN secret query used for creating or updating a secret.
/// <para>
/// When <see cref="SecretId"/> is <see langword="null"/> the secret name is available (create path).
/// When <see cref="SecretId"/> is non-null the secret already exists (update or conflict path).
/// The existing crypto fields (<see cref="Ciphertext"/>, <see cref="Nonce"/>, <see cref="EncryptedDek"/>)
/// and <see cref="Version"/> are only populated on the update path.
/// </para>
/// </summary>
public sealed record SecretWriteContext(
    Guid VaultId,
    string VaultName,
    string OwnerSid,
    string ContributorSid,
    string Thumbprint,
    Guid BindingId,
    Guid? SecretId,
    string? ReaderSid,
    byte[]? Ciphertext,
    byte[]? Nonce,
    byte[]? EncryptedDek,
    byte[]? Version);
