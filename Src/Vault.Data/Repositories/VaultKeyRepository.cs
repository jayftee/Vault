// <copyright file="VaultKeyRepository.cs" company="Acme">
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
/// Implements the <see cref="IVaultKeyRepository"/> interface to manage vault keys in the database.
/// </summary>
public class VaultKeyRepository : IVaultKeyRepository
{
    private readonly IDbSession _session;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<VaultKeyRepository> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultKeyRepository"/> class.
    /// </summary>
    /// <param name="session">The request-scoped database session.</param>
    /// <param name="loggerFactory">The factory to create loggers.</param>
    public VaultKeyRepository(IDbSession session, ILoggerFactory? loggerFactory = null)
    {
        Guard.Against.Null(session, nameof(session));

        _session = session;

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<VaultKeyRepository>();

        _logger.LogDebug("{VaultKeyRepository} initialized.", nameof(VaultKeyRepository));
    }

    /// <inheritdoc/>
    public async Task<VaultKey?> GetActiveKeyAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vaultId: {VaultId}", nameof(GetActiveKeyAsync), vaultId);

        const string sql = @"
            SELECT
                VaultKeyId,
                VaultId,
                Thumbprint,
                BindingId,
                KeyVersion,
                IsActive,
                CreatedBy,
                CreatedAt,
                ModifiedBy,
                ModifiedAt
            FROM dbo.VaultKey
            WHERE
                VaultId = @VaultId
                AND IsActive = 1;";

        return await _session.Connection.QuerySingleOrDefaultAsync<VaultKey>(
            new CommandDefinition(sql, new { VaultId = vaultId }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task ActivateKeyAsync(Guid vaultKeyId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vaultKeyId: {VaultKeyId}", nameof(ActivateKeyAsync), vaultKeyId);

        const string sql = @"
            UPDATE dbo.VaultKey
            SET
                IsActive = 1,
                ModifiedBy = @ModifiedBy,
                ModifiedAt = @ModifiedAt
            WHERE
                VaultKeyId = @VaultKeyId;";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(
                sql,
                new { VaultKeyId = vaultKeyId, ModifiedBy = modifiedBy, ModifiedAt = modifiedAt },
                transaction: _session.Transaction,
                cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task DeactivateKeyAsync(Guid vaultKeyId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vaultKeyId: {VaultKeyId}", nameof(DeactivateKeyAsync), vaultKeyId);

        const string sql = @"
            UPDATE dbo.VaultKey
            SET
                IsActive = 0,
                ModifiedBy = @ModifiedBy,
                ModifiedAt = @ModifiedAt
            WHERE
                VaultKeyId = @VaultKeyId;";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(
                sql,
                new { VaultKeyId = vaultKeyId, ModifiedBy = modifiedBy, ModifiedAt = modifiedAt },
                transaction: _session.Transaction,
                cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task CreateAsync(VaultKey key, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: key: [object]", nameof(CreateAsync));

        const string sql = @"
            INSERT INTO dbo.VaultKey
            (
                VaultKeyId,
                VaultId,
                Thumbprint,
                BindingId,
                KeyVersion,
                IsActive,
                CreatedBy,
                CreatedAt,
                ModifiedBy,
                ModifiedAt
            )
            VALUES
            (
                @VaultKeyId,
                @VaultId,
                @Thumbprint,
                @BindingId,
                @KeyVersion,
                @IsActive,
                @CreatedBy,
                @CreatedAt,
                @ModifiedBy,
                @ModifiedAt
            );";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(sql, key, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task DeleteInactiveByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vaultId: {VaultId}", nameof(DeleteInactiveByVaultIdAsync), vaultId);

        const string sql = @"
            DELETE FROM dbo.VaultKey
            WHERE
                VaultId = @VaultId
                AND IsActive = 0;";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(sql, new { VaultId = vaultId }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task DeleteByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vaultId: {VaultId}", nameof(DeleteByVaultIdAsync), vaultId);

        const string sql = @"
            DELETE FROM dbo.VaultKey
            WHERE
                VaultId = @VaultId;";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(sql, new { VaultId = vaultId }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }
}
