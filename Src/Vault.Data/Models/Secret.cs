// <copyright file="Secret.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Data.Models;

/// <summary>
/// Represents a secret stored in a vault.
/// </summary>
public record Secret(
    Guid SecretId,
    Guid VaultId,
    string SecretName,
    string? SecretUsage,
    byte[] Ciphertext,
    byte[] Nonce,
    byte[] EncryptedDek,
    string ReaderSid,
    bool IsDeleted,
    byte[] Version,
    string CreatedBy,
    DateTime CreatedAt,
    string ModifiedBy,
    DateTime ModifiedAt);
