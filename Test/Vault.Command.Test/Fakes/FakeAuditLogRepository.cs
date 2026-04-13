// <copyright file="FakeAuditLogRepository.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Data.Interfaces;
using Vault.Data.Models;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// In-memory test double for <see cref="IAuditLogRepository"/>.
/// </summary>
internal sealed class FakeAuditLogRepository : IAuditLogRepository
{
    private readonly List<AuditLog> _inserted = [];

    /// <summary>Gets all audit log entries inserted so far.</summary>
    public IReadOnlyList<AuditLog> Inserted => _inserted.AsReadOnly();

    /// <inheritdoc/>
    public Task InsertAsync(AuditLog audit, CancellationToken cancellationToken = default)
    {
        _inserted.Add(audit);
        return Task.CompletedTask;
    }
}
