// <copyright file="Vault.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Data.Models;

/// <summary>
/// Represents a vault that can store secrets.
/// </summary>
public record Vault(
    Guid VaultId,
    string VaultName,
    string VaultUsage,
    string OwnerSid,
    string ContributorSid,
    bool IsDeleted,
    string CreatedBy,
    DateTime CreatedAt,
    string ModifiedBy,
    DateTime ModifiedAt);
