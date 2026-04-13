// <copyright file="CliAuditSink.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models.Cqrs;
using Vault.Data.Interfaces;
using Vault.Data.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Synchronous <see cref="IAuditSink"/> for CLI commands.
/// Writes directly to <see cref="IAuditLogRepository"/> without using the background
/// channel, which is incompatible with short-lived CLI processes.
/// </summary>
public sealed class CliAuditSink : IAuditSink
{
    private readonly IAuditLogRepository _auditLogRepository;

    /// <summary>
    /// Initializes a new instance of the <see cref="CliAuditSink"/> class.
    /// </summary>
    /// <param name="auditLogRepository">Audit log repository.</param>
    public CliAuditSink(IAuditLogRepository auditLogRepository)
    {
        _auditLogRepository = Guard.Against.Null(auditLogRepository);
    }

    /// <inheritdoc/>
    public Task WriteAsync(AuditEntry entry, CancellationToken cancellationToken = default)
    {
        if (!Guid.TryParse(entry.CorrelationId, out var correlationId))
        {
            correlationId = Guid.NewGuid();
        }

        var log = new AuditLog(
            LogId: 0,
            CorrelationId: correlationId,
            VaultName: entry.VaultName,
            SecretName: entry.SecretName,
            Operation: entry.Operation,
            IPAddress: entry.CallerIp,
            Success: entry.Success,
            StatusCode: entry.StatusCode,
            Details: entry.Details,
            PerformedBy: entry.PerformedBy,
            PerformedBySid: entry.PerformedBySid,
            ApiVersion: entry.ApiVersion,
            PerformedAt: entry.PerformedAtUtc);

        return _auditLogRepository.InsertAsync(log, cancellationToken);
    }
}
