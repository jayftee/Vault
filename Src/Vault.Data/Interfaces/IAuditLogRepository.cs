// <copyright file="IAuditLogRepository.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Data.Models;

namespace Vault.Data.Interfaces;

/// <summary>
/// Defines the contract for a repository that manages audit logs for vault operations.
/// </summary>
public interface IAuditLogRepository
{
    /// <summary>
    /// Inserts a new audit log entry into the repository.
    /// </summary>
    /// <param name="audit">The audit log entry to insert.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    Task InsertAsync(AuditLog audit, CancellationToken cancellationToken = default);
}
