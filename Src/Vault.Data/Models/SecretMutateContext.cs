// <copyright file="SecretMutateContext.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Data.Models;

/// <summary>
/// Lean projection returned by the vault LEFT JOIN secret query used for soft-deleting or
/// restoring a secret. No vault-key join is needed because neither operation involves encryption.
/// Returns <see langword="null"/> from the repository when the vault does not exist or is deleted.
/// When the vault is found but the secret is absent, <see cref="SecretId"/> will be
/// <see langword="null"/> — callers must authorize against the vault SIDs before inspecting it.
/// </summary>
public sealed record SecretMutateContext(
    Guid VaultId,
    string VaultName,
    string OwnerSid,
    string ContributorSid,
    Guid? SecretId,
    string? SecretName,
    byte[]? Version,
    bool? IsDeleted,
    DateTime? ModifiedAt);
