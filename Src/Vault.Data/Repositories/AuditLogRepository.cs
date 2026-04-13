// <copyright file="AuditLogRepository.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Dapper;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Data.Interfaces;
using Vault.Data.Models;
using Vault.GuardClauses;

namespace Vault.Data.Repositories;

/// <summary>
/// Repository for handling audit log operations in the Vault system.
/// This repository intentionally retains <see cref="ISqlConnectionFactory"/> rather than
/// <see cref="IDbSession"/> because it is consumed by <c>AuditDrainService</c> which
/// runs in its own <see cref="Microsoft.Extensions.DependencyInjection.IServiceScope"/>
/// outside the HTTP request lifecycle and must not share the request transaction.
/// </summary>
public class AuditLogRepository : IAuditLogRepository
{
    private readonly ISqlConnectionFactory _connectionFactory;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<AuditLogRepository> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="AuditLogRepository"/> class.
    /// </summary>
    /// <param name="connectionFactory">The SQL connection factory.</param>
    /// <param name="loggerFactory">The logger factory.</param>
    public AuditLogRepository(ISqlConnectionFactory connectionFactory, ILoggerFactory? loggerFactory = null)
    {
        Guard.Against.Null(connectionFactory, nameof(connectionFactory));

        _connectionFactory = connectionFactory;

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;

        _logger = _loggerFactory.CreateLogger<AuditLogRepository>();
    }

    /// <inheritdoc/>
    public async Task InsertAsync(AuditLog audit, CancellationToken cancellationToken = default)
    {
        Guard.Against.Null(audit, nameof(audit));

        _logger.LogDebug(
            "Inserting AuditLog {CorrelationId} {VaultName}, {SecretName}, {Operation}, {IPAddress}, {Success}, {StatusCode}, {Details}, {PerformedBy}, {PerformedBySid}, {ApiVersion}, {PerformedAt}",
            audit.CorrelationId,
            audit.VaultName,
            audit.SecretName,
            audit.Operation,
            audit.IPAddress,
            audit.Success,
            audit.StatusCode,
            audit.Details,
            audit.PerformedBy,
            audit.PerformedBySid,
            audit.ApiVersion,
            audit.PerformedAt);

        const string sql = @"
            INSERT INTO dbo.VaultAuditLog
            (
            CorrelationId,
            VaultName,
            SecretName,
            Operation,
            IPAddress,
            Success,
            StatusCode,
            Details,
            PerformedBy,
            PerformedBySid,
            ApiVersion,
            PerformedAt
            )
            VALUES
            (
                @CorrelationId,
                @VaultName,
                @SecretName,
                @Operation,
                @IPAddress,
                @Success,
                @StatusCode,
                @Details,
                @PerformedBy,
                @PerformedBySid,
                @ApiVersion,
                @PerformedAt
            );
            ";

        using var connection = _connectionFactory.CreateConnection();

        // cancellationToken is not forwarded to Dapper intentionally: audit records must be
        // persisted regardless of whether the caller's request was cancelled. Dropping an audit
        // entry because the HTTP client disconnected would create silent gaps in the audit trail.
        await connection.ExecuteAsync(sql, audit);
    }
}
