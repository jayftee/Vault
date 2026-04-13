// <copyright file="SecretWriteResult.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Data.Models;

/// <summary>
/// Projection returned by the SQL OUTPUT clause on INSERT, UPDATE, or RESTORE operations.
/// Eliminates the post-write re-fetch that was previously required to obtain the
/// server-generated <see cref="Version"/> rowversion for ETag construction.
/// </summary>
public sealed record SecretWriteResult(
    string SecretName,
    byte[] Version,
    DateTime CreatedAt,
    DateTime ModifiedAt);
