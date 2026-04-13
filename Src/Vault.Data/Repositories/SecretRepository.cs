// <copyright file="SecretRepository.cs" company="Acme">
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
/// Implements the <see cref="ISecretRepository"/> interface to manage secrets in the vault.
/// </summary>
public class SecretRepository : ISecretRepository
{
    private readonly IDbSession _session;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<SecretRepository> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="SecretRepository"/> class.
    /// </summary>
    /// <param name="session">The request-scoped database session.</param>
    /// <param name="loggerFactory">The factory to create loggers.</param>
    public SecretRepository(IDbSession session, ILoggerFactory? loggerFactory = null)
    {
        Guard.Against.Null(session, nameof(session));

        _session = session;

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<SecretRepository>();

        _logger.LogDebug("{SecretRepository} initialized.", nameof(SecretRepository));
    }

    /// <inheritdoc/>
    public async Task CreateAsync(Secret secret, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: secret: [object]", nameof(CreateAsync));

        const string sql = @"
            INSERT INTO dbo.VaultSecret
            (
                SecretId,
                VaultId,
                SecretName,
                SecretUsage,
                Ciphertext,
                Nonce,
                EncryptedDek,
                ReaderSid,
                IsDeleted,
                CreatedBy,
                CreatedAt,
                ModifiedBy,
                ModifiedAt
            )
            VALUES
            (
                @SecretId,
                @VaultId,
                @SecretName,
                @SecretUsage,
                @Ciphertext,
                @Nonce,
                @EncryptedDek,
                @ReaderSid,
                @IsDeleted,
                @CreatedBy,
                @CreatedAt,
                @ModifiedBy,
                @ModifiedAt
            );
            ";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(sql, secret, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task SoftDeleteAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: secretId: {SecretId}", nameof(SoftDeleteAsync), secretId);

        const string sql = @"
            UPDATE dbo.VaultSecret
            SET
                IsDeleted = 1,
                ModifiedBy = @ModifiedBy,
                ModifiedAt = @ModifiedAt
            WHERE
                SecretId = @SecretId;";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(sql, new { SecretId = secretId, ModifiedBy = modifiedBy, ModifiedAt = modifiedAt }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<SecretReadContext>> GetAllActiveReadContextsAsync(string vaultName, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug(
            "{Method}: vaultName: {VaultName}",
            nameof(GetAllActiveReadContextsAsync),
            vaultName);

        const string sql = @"
            SELECT
                v.VaultId,
                v.VaultName,
                v.OwnerSid,
                v.ContributorSid,
                vk.Thumbprint,
                vk.BindingId,
                s.SecretId,
                s.SecretName,
                s.ReaderSid,
                s.Ciphertext,
                s.Nonce,
                s.EncryptedDek,
                s.Version,
                s.CreatedAt,
                s.ModifiedAt
            FROM dbo.Vault v
            INNER JOIN dbo.VaultKey vk ON vk.VaultId = v.VaultId AND vk.IsActive = 1
            INNER JOIN dbo.VaultSecret s ON s.VaultId = v.VaultId AND s.IsDeleted = 0
            WHERE v.VaultName = @VaultName
              AND v.IsDeleted = 0
            ORDER BY s.SecretName;";

        var rows = await _session.Connection.QueryAsync<SecretReadContext>(
            new CommandDefinition(sql, new { VaultName = vaultName }, transaction: _session.Transaction, cancellationToken: cancellationToken));

        return rows.ToList();
    }

    /// <inheritdoc/>
    public async Task<SecretReadContext?> GetSecretReadContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug(
            "{Method}: vaultName: {VaultName}, secretName: {SecretName}",
            nameof(GetSecretReadContextAsync),
            vaultName,
            secretName);

        const string sql = @"
            SELECT
                v.VaultId,
                v.VaultName,
                v.OwnerSid,
                v.ContributorSid,
                vk.Thumbprint,
                vk.BindingId,
                s.SecretId,
                s.SecretName,
                s.ReaderSid,
                s.Ciphertext,
                s.Nonce,
                s.EncryptedDek,
                s.Version,
                s.CreatedAt,
                s.ModifiedAt
            FROM dbo.Vault v
            INNER JOIN dbo.VaultKey vk ON vk.VaultId   = v.VaultId AND vk.IsActive  = 1
            LEFT  JOIN dbo.VaultSecret   s  ON s.VaultId    = v.VaultId
                                       AND s.SecretName = @SecretName
                                       AND s.IsDeleted  = 0
            WHERE v.VaultName = @VaultName
              AND v.IsDeleted = 0;";

        return await _session.Connection.QuerySingleOrDefaultAsync<SecretReadContext>(
            new CommandDefinition(sql, new { VaultName = vaultName, SecretName = secretName }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task<SecretWriteContext?> GetSecretWriteContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug(
            "{Method}: vaultName: {VaultName}, secretName: {SecretName}",
            nameof(GetSecretWriteContextAsync),
            vaultName,
            secretName);

        const string sql = @"
            SELECT
                v.VaultId,
                v.VaultName,
                v.OwnerSid,
                v.ContributorSid,
                vk.Thumbprint,
                vk.BindingId,
                s.SecretId,
                s.ReaderSid,
                s.Ciphertext,
                s.Nonce,
                s.EncryptedDek,
                s.Version
            FROM dbo.Vault v
            INNER JOIN dbo.VaultKey vk ON vk.VaultId   = v.VaultId AND vk.IsActive  = 1
            LEFT  JOIN dbo.VaultSecret   s  ON s.VaultId    = v.VaultId
                                       AND s.SecretName = @SecretName
                                       AND s.IsDeleted  = 0
            WHERE v.VaultName = @VaultName
              AND v.IsDeleted = 0;";

        return await _session.Connection.QuerySingleOrDefaultAsync<SecretWriteContext>(
            new CommandDefinition(sql, new { VaultName = vaultName, SecretName = secretName }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task<SecretMutateContext?> GetSecretMutateContextAsync(string vaultName, string secretName, bool findDeleted, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug(
            "{Method}: vaultName: {VaultName}, secretName: {SecretName}, findDeleted: {FindDeleted}",
            nameof(GetSecretMutateContextAsync),
            vaultName,
            secretName,
            findDeleted);

        const string sql = @"
            SELECT
                v.VaultId,
                v.VaultName,
                v.OwnerSid,
                v.ContributorSid,
                s.SecretId,
                s.SecretName,
                s.Version,
                s.IsDeleted,
                s.ModifiedAt
            FROM dbo.Vault v
            LEFT  JOIN dbo.VaultSecret s ON s.VaultId    = v.VaultId
                                    AND s.SecretName = @SecretName
                                    AND s.IsDeleted  = @IsDeleted
            WHERE v.VaultName = @VaultName
              AND v.IsDeleted = 0;";

        return await _session.Connection.QuerySingleOrDefaultAsync<SecretMutateContext>(
            new CommandDefinition(sql, new { VaultName = vaultName, SecretName = secretName, IsDeleted = findDeleted }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<SecretListProjection>> ListByVaultNameAsync(string vaultName, bool showDeleted, string? nameFilter, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug(
            "{Method}: vaultName: {VaultName}, showDeleted: {ShowDeleted}, nameFilter: {NameFilter}",
            nameof(ListByVaultNameAsync),
            vaultName,
            showDeleted,
            nameFilter);

        const string sql = @"
            SELECT
                v.VaultId,
                v.VaultName,
                v.OwnerSid,
                v.ContributorSid,
                s.SecretName,
                s.ReaderSid,
                s.CreatedAt,
                s.ModifiedAt,
                s.IsDeleted
            FROM dbo.VaultSecret s
            INNER JOIN dbo.Vault v ON v.VaultId  = s.VaultId
            WHERE v.VaultName  = @VaultName
              AND v.IsDeleted  = 0
              AND (@ShowDeleted = 1 OR s.IsDeleted = 0)
              AND (@NameFilter IS NULL OR s.SecretName LIKE '%' + @NameFilter + '%');";

        var rows = await _session.Connection.QueryAsync<SecretListProjection>(
            new CommandDefinition(sql, new { VaultName = vaultName, ShowDeleted = showDeleted, NameFilter = nameFilter }, transaction: _session.Transaction, cancellationToken: cancellationToken));

        return rows.ToList();
    }

    /// <inheritdoc/>
    public async Task<SecretWriteResult> CreateAndReturnAsync(Secret secret, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: secret: [object]", nameof(CreateAndReturnAsync));

        const string sql = @"
            INSERT INTO dbo.VaultSecret
            (
                SecretId,
                VaultId,
                SecretName,
                SecretUsage,
                Ciphertext,
                Nonce,
                EncryptedDek,
                ReaderSid,
                IsDeleted,
                CreatedBy,
                CreatedAt,
                ModifiedBy,
                ModifiedAt
            )
            OUTPUT
                INSERTED.SecretName,
                INSERTED.Version,
                INSERTED.CreatedAt,
                INSERTED.ModifiedAt
            VALUES
            (
                @SecretId,
                @VaultId,
                @SecretName,
                @SecretUsage,
                @Ciphertext,
                @Nonce,
                @EncryptedDek,
                @ReaderSid,
                @IsDeleted,
                @CreatedBy,
                @CreatedAt,
                @ModifiedBy,
                @ModifiedAt
            );";

        return await _session.Connection.QuerySingleAsync<SecretWriteResult>(
            new CommandDefinition(sql, secret, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task<SecretWriteResult> UpdateAndReturnAsync(
        Guid secretId,
        byte[] ciphertext,
        byte[] nonce,
        byte[] encryptedDek,
        string readerSid,
        string modifiedBy,
        DateTime modifiedAt,
        CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: secretId: {SecretId}", nameof(UpdateAndReturnAsync), secretId);

        const string sql = @"
            UPDATE dbo.VaultSecret
            SET
                Ciphertext  = @Ciphertext,
                Nonce       = @Nonce,
                EncryptedDek = @EncryptedDek,
                ReaderSid   = @ReaderSid,
                ModifiedBy  = @ModifiedBy,
                ModifiedAt  = @ModifiedAt
            OUTPUT
                INSERTED.SecretName,
                INSERTED.Version,
                INSERTED.CreatedAt,
                INSERTED.ModifiedAt
            WHERE SecretId = @SecretId;";

        return await _session.Connection.QuerySingleAsync<SecretWriteResult>(
            new CommandDefinition(
                sql,
                new { SecretId = secretId, Ciphertext = ciphertext, Nonce = nonce, EncryptedDek = encryptedDek, ReaderSid = readerSid, ModifiedBy = modifiedBy, ModifiedAt = modifiedAt },
                transaction: _session.Transaction,
                cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task<SecretWriteResult?> UpdateAndReturnIfVersionMatchesAsync(
        Guid secretId,
        byte[] expectedVersion,
        byte[] ciphertext,
        byte[] nonce,
        byte[] encryptedDek,
        string readerSid,
        string modifiedBy,
        DateTime modifiedAt,
        CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: secretId: {SecretId}", nameof(UpdateAndReturnIfVersionMatchesAsync), secretId);

        const string sql = @"
            UPDATE dbo.VaultSecret
            SET
                Ciphertext   = @Ciphertext,
                Nonce        = @Nonce,
                EncryptedDek = @EncryptedDek,
                ReaderSid    = @ReaderSid,
                ModifiedBy   = @ModifiedBy,
                ModifiedAt   = @ModifiedAt
            OUTPUT
                INSERTED.SecretName,
                INSERTED.Version,
                INSERTED.CreatedAt,
                INSERTED.ModifiedAt
            WHERE SecretId = @SecretId
              AND Version = @ExpectedVersion;";

        return await _session.Connection.QuerySingleOrDefaultAsync<SecretWriteResult>(
            new CommandDefinition(
                sql,
                new
                {
                    SecretId = secretId,
                    ExpectedVersion = expectedVersion,
                    Ciphertext = ciphertext,
                    Nonce = nonce,
                    EncryptedDek = encryptedDek,
                    ReaderSid = readerSid,
                    ModifiedBy = modifiedBy,
                    ModifiedAt = modifiedAt,
                },
                transaction: _session.Transaction,
                cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task<SecretWriteResult> RestoreAndReturnAsync(
        Guid secretId,
        string modifiedBy,
        DateTime modifiedAt,
        CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: secretId: {SecretId}", nameof(RestoreAndReturnAsync), secretId);

        const string sql = @"
            UPDATE dbo.VaultSecret
            SET
                IsDeleted  = 0,
                ModifiedBy = @ModifiedBy,
                ModifiedAt = @ModifiedAt
            OUTPUT
                INSERTED.SecretName,
                INSERTED.Version,
                INSERTED.CreatedAt,
                INSERTED.ModifiedAt
            WHERE SecretId = @SecretId;";

        return await _session.Connection.QuerySingleAsync<SecretWriteResult>(
            new CommandDefinition(
                sql,
                new { SecretId = secretId, ModifiedBy = modifiedBy, ModifiedAt = modifiedAt },
                transaction: _session.Transaction,
                cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task DeleteSoftDeletedByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vaultId: {VaultId}", nameof(DeleteSoftDeletedByVaultIdAsync), vaultId);

        const string sql = "DELETE FROM dbo.VaultSecret WHERE VaultId = @VaultId AND IsDeleted = 1;";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(sql, new { VaultId = vaultId }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }

    /// <inheritdoc/>
    public async Task DeleteByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        _logger.LogDebug("{Method}: vaultId: {VaultId}", nameof(DeleteByVaultIdAsync), vaultId);

        const string sql = "DELETE FROM dbo.VaultSecret WHERE VaultId = @VaultId;";

        await _session.Connection.ExecuteAsync(
            new CommandDefinition(sql, new { VaultId = vaultId }, transaction: _session.Transaction, cancellationToken: cancellationToken));
    }
}
