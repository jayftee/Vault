// <copyright file="SecretListProjection.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Data.Models;

/// <summary>
/// Lean projection returned by the vault INNER JOIN secret query used for listing secrets.
/// Contains only the fields required for per-row authorization and response construction.
/// Crypto fields are intentionally excluded because listing never decrypts.
/// </summary>
public sealed record SecretListProjection(
    Guid VaultId,
    string VaultName,
    string OwnerSid,
    string ContributorSid,
    string SecretName,
    string ReaderSid,
    DateTime CreatedAt,
    DateTime ModifiedAt,
    bool IsDeleted);
