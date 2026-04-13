// <copyright file="VaultKey.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Data.Models;

/// <summary>
/// Represents a key associated with a vault.
/// </summary>
public record VaultKey(
    Guid VaultKeyId,
    Guid VaultId,
    string Thumbprint,
    Guid BindingId,
    int KeyVersion,
    bool IsActive,
    string CreatedBy,
    DateTime CreatedAt,
    string ModifiedBy,
    DateTime ModifiedAt);
