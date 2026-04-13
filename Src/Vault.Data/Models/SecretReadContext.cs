// <copyright file="SecretReadContext.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Data.Models;

/// <summary>
/// Flat projection returned by the vault+key INNER JOIN, secret LEFT JOIN query used for reading
/// a secret. Contains everything needed to authorize and decrypt a single secret in one round trip.
/// Returns <see langword="null"/> from the repository when the vault or its active key does not
/// exist. When the vault and key are found but the secret is absent, <see cref="SecretId"/> will
/// be <see langword="null"/> — callers must authorize against the vault SIDs before inspecting it.
/// </summary>
public sealed record SecretReadContext(
    Guid VaultId,
    string VaultName,
    string OwnerSid,
    string ContributorSid,
    string Thumbprint,
    Guid BindingId,
    Guid? SecretId,
    string? SecretName,
    string? ReaderSid,
    byte[]? Ciphertext,
    byte[]? Nonce,
    byte[]? EncryptedDek,
    byte[]? Version,
    DateTime? CreatedAt,
    DateTime? ModifiedAt);
