// <copyright file="VaultRepository.cs" company="Acme">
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
/// Implements the <see cref="IVaultRepository"/> interface to provide data access for vaults.
/// </summary>
public class VaultRepository : IVaultRepository
{
    private readonly IDbSession _session;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<VaultRepository> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="VaultRepository"/> class.
    /// </summary>
    /// <param name="session">The request-scoped database session.</param>
    /// <param name="loggerFactory">The factory to create loggers.</param>
    public VaultRepository(IDbSession session, ILoggerFactory? loggerFactory = null)
    {
        Guard.Against.Null(session, nameof(session));

        _session = session;

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<VaultRepository>();

        _logger.LogDebug("{VaultRepository} initialized.", nameof(VaultRepository));
    }

    /// <inheritdoc/>
    public async Task CreateAsync(Vault.Data.Models.Vault vault, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vault: [object]", nameof(CreateAsync));

        const string sql = @"
            INSERT INTO dbo.Vault
            (
                VaultId,
                VaultName,
                VaultUsage,
                OwnerSid,
                ContributorSid,
                IsDeleted,
                CreatedBy,
                CreatedAt,
                ModifiedBy,
                ModifiedAt
            )
            VALUES
            (
                @VaultId,
                @VaultName,
                @VaultUsage,
                @OwnerSid,
                @ContributorSid,
                @IsDeleted,
                @CreatedBy,
                @CreatedAt,
                @ModifiedBy,
                @ModifiedAt
            );";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(sql, vault, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task<Vault.Data.Models.Vault?> GetByNameAsync(string vaultName, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vaultName: {VaultName}", nameof(GetByNameAsync), vaultName);

        const string sql = @"
            SELECT
                VaultId,
                VaultName,
                VaultUsage,
                OwnerSid,
                ContributorSid,
                IsDeleted,
                CreatedBy,
                CreatedAt,
                ModifiedBy,
                ModifiedAt
            FROM dbo.Vault
            WHERE
                VaultName = @VaultName;";

        return await _session.Connection.QuerySingleOrDefaultAsync<Vault.Data.Models.Vault>(
            new CommandDefinition(sql, new { VaultName = vaultName }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<Vault.Data.Models.Vault>> ListAsync(CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}", nameof(ListAsync));

        const string sql = @"
            SELECT
                VaultId,
                VaultName,
                VaultUsage,
                OwnerSid,
                ContributorSid,
                IsDeleted,
                CreatedBy,
                CreatedAt,
                ModifiedBy,
                ModifiedAt
            FROM dbo.Vault
            WHERE
                IsDeleted = 0
            ORDER BY
                CreatedAt,
                VaultName;";

        var vaults = await _session.Connection.QueryAsync<Vault.Data.Models.Vault>(
            new CommandDefinition(sql, transaction: _session.Transaction, cancellationToken: cancellationToken));

        return vaults.ToList();
    }

    /// <inheritdoc/>
    public async Task UpdateAsync(Vault.Data.Models.Vault vault, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vault: [object]", nameof(UpdateAsync));

        const string sql = @"
            UPDATE dbo.Vault
            SET
                VaultName = @VaultName,
                VaultUsage = @VaultUsage,
                OwnerSid = @OwnerSid,
                ContributorSid = @ContributorSid,
                IsDeleted = @IsDeleted,
                ModifiedBy = @ModifiedBy,
                ModifiedAt = @ModifiedAt
            WHERE
                VaultId = @VaultId;";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(sql, vault, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task DeleteByIdAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vaultId: {VaultId}", nameof(DeleteByIdAsync), vaultId);

        const string sql = @"
            DELETE FROM dbo.Vault
            WHERE
                VaultId = @VaultId;";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(sql, new { VaultId = vaultId }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }
}
