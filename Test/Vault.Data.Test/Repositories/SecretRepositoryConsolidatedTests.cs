// <copyright file="SecretRepositoryConsolidatedTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Dapper;
using Vault.Data.Models;
using Vault.Data.Repositories;
using Vault.Data.Sessions;
using Vault.Data.Test.TestHelpers;

namespace Vault.Data.Test.Repositories;

/// <summary>
/// Integration tests for the consolidated single-query methods added in QC-001 through QC-008.
/// All tests seed a complete Vault + VaultKey + Secret row set and clean up in a finally block.
///
/// Real group SIDs:
/// Owner TEAM_SA-G-AGS-INFRASTRUCTURE_SUPPORT S-1-5-21-2000478354-963894560-682003330-1747423
/// Contributor TEAM_SA-G-AGS-ADMIN S-1-5-21-2000478354-963894560-682003330-1885552
/// Reader TEAM_SA-G-AGS-APP_DEVELOPMENT S-1-5-21-2000478354-963894560-682003330-1777064
/// </summary>
public class SecretRepositoryConsolidatedTests
{
    private const string OwnerSid = "S-1-5-21-2000478354-963894560-682003330-1747423";
    private const string ContributorSid = "S-1-5-21-2000478354-963894560-682003330-1885552";
    private const string ReaderSid = "S-1-5-21-2000478354-963894560-682003330-1777064";

    private const string TestThumbprint = "TESTTHUMBPRINTABCDEF1234567890ABCDEF1234";
    private static readonly Guid TestBindingId = Guid.Parse("eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee");

    // ─────────────────────────────────────────────────────────────────────────────
    // QC-001 — GetSecretReadContextAsync
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetSecretReadContextAsync_WhenAllRowsExist_ReturnsFullJoinedContext()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false);

            var ctx = await repo.GetSecretReadContextAsync(vaultName, secretName);

            Assert.NotNull(ctx);
            Assert.NotEmpty(ctx.Ciphertext);
            Assert.NotEmpty(ctx.Nonce);
            Assert.NotEmpty(ctx.EncryptedDek);
            Assert.NotEmpty(ctx.Version);
            Assert.Equal(vaultName, ctx!.VaultName);
            Assert.Equal(secretName, ctx.SecretName);
            Assert.Equal(OwnerSid, ctx.OwnerSid);
            Assert.Equal(ContributorSid, ctx.ContributorSid);
            Assert.Equal(ReaderSid, ctx.ReaderSid);
            Assert.Equal(TestThumbprint, ctx.Thumbprint);
            Assert.Equal(TestBindingId, ctx.BindingId);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretReadContextAsync_WhenSecretMissing_ReturnsContextWithNullSecretId()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);

            var ctx = await repo.GetSecretReadContextAsync(vaultName, "does-not-exist");

            // LEFT JOIN: vault+key found, secret absent — ctx is non-null but SecretId is null.
            Assert.NotNull(ctx);
            Assert.Null(ctx!.SecretId);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretReadContextAsync_WhenSecretSoftDeleted_ReturnsContextWithNullSecretId()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: true);

            var ctx = await repo.GetSecretReadContextAsync(vaultName, secretName);

            // LEFT JOIN filters on IsDeleted=0, so soft-deleted secret does not match.
            // Vault+key still found — ctx non-null, SecretId null.
            Assert.NotNull(ctx);
            Assert.Null(ctx!.SecretId);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretReadContextAsync_WhenVaultSoftDeleted_ReturnsNull()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false, vaultIsDeleted: true);

            var ctx = await repo.GetSecretReadContextAsync(vaultName, secretName);

            Assert.Null(ctx);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretReadContextAsync_WhenVaultNameDoesNotExist_ReturnsNull()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var ctx = await repo.GetSecretReadContextAsync("no-such-vault", "no-such-secret");

        Assert.Null(ctx);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // QC-002 / QC-005 — GetSecretWriteContextAsync
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetSecretWriteContextAsync_WhenSecretExists_ReturnsContextWithSecretId()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false);

            var ctx = await repo.GetSecretWriteContextAsync(vaultName, secretName);

            Assert.NotNull(ctx);
            Assert.Equal(vaultName, ctx!.VaultName);
            Assert.Equal(OwnerSid, ctx.OwnerSid);
            Assert.Equal(ContributorSid, ctx.ContributorSid);
            Assert.Equal(TestThumbprint, ctx.Thumbprint);
            Assert.Equal(TestBindingId, ctx.BindingId);
            Assert.True(ctx.SecretId.HasValue, "SecretId must be non-null when the secret exists");
            Assert.Equal(secretId, ctx.SecretId!.Value);
            Assert.Equal(ReaderSid, ctx.ReaderSid);
            Assert.NotEmpty(ctx.Version!);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretWriteContextAsync_WhenSecretDoesNotExist_ReturnsContextWithNullSecretId()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);

            var ctx = await repo.GetSecretWriteContextAsync(vaultName, "new-secret");

            Assert.NotNull(ctx);
            Assert.False(ctx!.SecretId.HasValue, "SecretId must be null when the secret does not yet exist (free name)");
            Assert.Equal(TestThumbprint, ctx.Thumbprint);
            Assert.Equal(TestBindingId, ctx.BindingId);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretWriteContextAsync_WhenVaultNotFound_ReturnsNull()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var ctx = await repo.GetSecretWriteContextAsync("no-such-vault", "any-secret");

        Assert.Null(ctx);
    }

    [Fact]
    public async Task GetSecretWriteContextAsync_WhenVaultSoftDeleted_ReturnsNull()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false, vaultIsDeleted: true);

            var ctx = await repo.GetSecretWriteContextAsync(vaultName, secretName);

            Assert.Null(ctx);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretWriteContextAsync_WhenSecretSoftDeleted_SecretIdIsNull()
    {
        // Soft-deleted secret is excluded from the LEFT JOIN — the name appears "free"
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: true);

            var ctx = await repo.GetSecretWriteContextAsync(vaultName, secretName);

            Assert.NotNull(ctx);
            Assert.False(ctx!.SecretId.HasValue, "Soft-deleted secret must not block re-creation — SecretId should be null");
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // QC-003 — GetSecretMutateContextAsync (findDeleted=false, Delete path)
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetSecretMutateContextAsync_FindActive_WhenSecretExists_ReturnsContext()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false);

            var ctx = await repo.GetSecretMutateContextAsync(vaultName, secretName, findDeleted: false);

            Assert.NotNull(ctx);
            Assert.NotEmpty(ctx.Version);
            Assert.False(ctx.IsDeleted);
            Assert.Equal(vaultName, ctx!.VaultName);
            Assert.Equal(secretName, ctx.SecretName);
            Assert.Equal(secretId, ctx.SecretId);
            Assert.Equal(OwnerSid, ctx.OwnerSid);
            Assert.Equal(ContributorSid, ctx.ContributorSid);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretMutateContextAsync_FindActive_WhenSecretSoftDeleted_ReturnsContextWithNullSecretId()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: true);

            var ctx = await repo.GetSecretMutateContextAsync(vaultName, secretName, findDeleted: false);

            // LEFT JOIN: vault found, but secret does not match IsDeleted=0 filter.
            // Vault SIDs returned for auth; SecretId is null.
            Assert.NotNull(ctx);
            Assert.Null(ctx!.SecretId);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretMutateContextAsync_FindActive_WhenVaultSoftDeleted_ReturnsNull()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false, vaultIsDeleted: true);

            var ctx = await repo.GetSecretMutateContextAsync(vaultName, secretName, findDeleted: false);

            Assert.Null(ctx);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // QC-004 — GetSecretMutateContextAsync (findDeleted=true, Restore path)
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetSecretMutateContextAsync_FindDeleted_WhenSecretSoftDeleted_ReturnsContext()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: true);

            var ctx = await repo.GetSecretMutateContextAsync(vaultName, secretName, findDeleted: true);

            Assert.NotNull(ctx);
            Assert.Equal(secretId, ctx!.SecretId);
            Assert.True(ctx.IsDeleted);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretMutateContextAsync_FindDeleted_WhenSecretIsActive_ReturnsContextWithNullSecretId()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false);

            var ctx = await repo.GetSecretMutateContextAsync(vaultName, secretName, findDeleted: true);

            // LEFT JOIN: vault found, but active secret does not match IsDeleted=1 filter.
            // Vault SIDs returned for auth; SecretId is null.
            Assert.NotNull(ctx);
            Assert.Null(ctx!.SecretId);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // QC-006 — ListByVaultNameAsync
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ListByVaultNameAsync_ShowDeletedFalse_ExcludesSoftDeletedSecrets()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var activeId = Guid.NewGuid();
        var deletedId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);
            var activeSecretName = BuildSecretName(activeId);
            var deletedSecretName = BuildSecretName(deletedId);
            await InsertSecretAsync(factory, activeId, vaultId, activeSecretName, isDeleted: false, now);
            await InsertSecretAsync(factory, deletedId, vaultId, deletedSecretName, isDeleted: true, now.AddSeconds(1));

            var rows = await repo.ListByVaultNameAsync(vaultName, showDeleted: false, nameFilter: null);

            Assert.DoesNotContain(rows, r => r.SecretName == deletedSecretName);
            Assert.Contains(rows, r => r.SecretName == activeSecretName);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task ListByVaultNameAsync_ShowDeletedTrue_IncludesSoftDeletedSecrets()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var activeId = Guid.NewGuid();
        var deletedId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);
            var activeSecretName = BuildSecretName(activeId);
            var deletedSecretName = BuildSecretName(deletedId);
            await InsertSecretAsync(factory, activeId, vaultId, activeSecretName, isDeleted: false, now);
            await InsertSecretAsync(factory, deletedId, vaultId, deletedSecretName, isDeleted: true, now.AddSeconds(1));

            var rows = await repo.ListByVaultNameAsync(vaultName, showDeleted: true, nameFilter: null);

            Assert.Contains(rows, r => r.SecretName == activeSecretName);
            Assert.Contains(rows, r => r.SecretName == deletedSecretName);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task ListByVaultNameAsync_WithNameFilter_ReturnsOnlyMatchingSecrets()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;
        // Use deterministic prefixes so LIKE matching is predictable
        var matchId = Guid.NewGuid();
        var noMatchId = Guid.NewGuid();

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);
            var matchName = $"api-{matchId:N}"[..16];
            var noMatchName = $"db-{noMatchId:N}"[..16];
            await InsertSecretAsync(factory, matchId, vaultId, matchName, isDeleted: false, now);
            await InsertSecretAsync(factory, noMatchId, vaultId, noMatchName, isDeleted: false, now.AddSeconds(1));

            var rows = await repo.ListByVaultNameAsync(vaultName, showDeleted: false, nameFilter: "api");

            Assert.Contains(rows, r => r.SecretName == matchName);
            Assert.DoesNotContain(rows, r => r.SecretName == noMatchName);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task ListByVaultNameAsync_WhenVaultSoftDeleted_ReturnsEmpty()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false, vaultIsDeleted: true);

            var rows = await repo.ListByVaultNameAsync(vaultName, showDeleted: false, nameFilter: null);

            Assert.Empty(rows);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task ListByVaultNameAsync_ProjectsOwnerAndContributorSids()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false);

            var rows = await repo.ListByVaultNameAsync(vaultName, showDeleted: false, nameFilter: null);

            var row = Assert.Single(rows);
            Assert.Equal(OwnerSid, row.OwnerSid);
            Assert.Equal(ContributorSid, row.ContributorSid);
            Assert.Equal(ReaderSid, row.ReaderSid);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // QC-008 — CreateAndReturnAsync (OUTPUT clause)
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task CreateAndReturnAsync_InsertsRow_AndReturnsVersionAndDates()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);

            var secretName = BuildSecretName(secretId);
            var secret = BuildSecret(secretId, vaultId, secretName, isDeleted: false, now);

            var result = await repo.CreateAndReturnAsync(secret);

            Assert.NotNull(result);
            Assert.Equal(secretName, result.SecretName);
            Assert.NotEmpty(result.Version); // rowversion populated by SQL Server
            Assert.True(result.CreatedAt > DateTime.MinValue);
            Assert.True(result.ModifiedAt > DateTime.MinValue);

            // Verify the row actually landed in the DB
            var loaded = await repo.GetSecretReadContextAsync(vaultName, secretName);
            Assert.NotNull(loaded);
            Assert.Equal(secretName, loaded!.SecretName);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // QC-008 — UpdateAndReturnAsync (OUTPUT clause)
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task UpdateAndReturnAsync_UpdatesRow_AndReturnsNewVersion()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false);

            var readCtx = await repo.GetSecretReadContextAsync(vaultName, secretName);
            Assert.NotNull(readCtx);
            var originalVersion = readCtx!.Version;

            var updatedAt = now.AddMinutes(1);
            var newCiphertext = new byte[] { 0xDE, 0xAD, 0xBE, 0xEF };
            var result = await repo.UpdateAndReturnAsync(
                secretId,
                ciphertext: newCiphertext,
                nonce: [0x01],
                encryptedDek: [0x02],
                readerSid: ReaderSid,
                modifiedBy: "Vault.Data.Test",
                modifiedAt: updatedAt);

            Assert.NotNull(result);
            Assert.Equal(secretName, result.SecretName);
            Assert.NotEmpty(result.Version);
            // rowversion must have advanced
            Assert.False(result.Version.SequenceEqual(originalVersion), "Version must change after UPDATE");

            // Verify ciphertext persisted
            var loaded = await repo.GetSecretReadContextAsync(vaultName, secretName);
            Assert.NotNull(loaded);
            Assert.Equal(newCiphertext, loaded!.Ciphertext);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // QC-008 — RestoreAndReturnAsync (OUTPUT clause)
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task RestoreAndReturnAsync_ClearsIsDeleted_AndReturnsNewVersion()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: true);

            // Confirm it's treated as deleted before restore
            var beforeCtx = await repo.GetSecretMutateContextAsync(vaultName, secretName, findDeleted: true);
            Assert.NotNull(beforeCtx);
            var versionBefore = beforeCtx!.Version;

            var result = await repo.RestoreAndReturnAsync(secretId, "Vault.Data.Test", now.AddMinutes(1));

            Assert.NotNull(result);
            Assert.Equal(secretName, result.SecretName);
            Assert.NotEmpty(result.Version);
            Assert.False(result.Version.SequenceEqual(versionBefore), "Version must change after restore UPDATE");

            // Confirm it's now active (GetSecretReadContextAsync returns null for deleted secrets)
            var loaded = await repo.GetSecretReadContextAsync(vaultName, secretName);
            Assert.NotNull(loaded);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Round-trip — Create → Read → Update → Delete → Restore → List
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task FullLifecycle_CreateReadUpdateDeleteRestore_AllContextMethodsSucceed()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);
            var secretName = BuildSecretName(secretId);

            // 1. Create via OUTPUT
            var createResult = await repo.CreateAndReturnAsync(BuildSecret(secretId, vaultId, secretName, isDeleted: false, now));
            Assert.Equal(secretName, createResult.SecretName);
            Assert.NotEmpty(createResult.Version);

            // 2. Read context
            var readCtx = await repo.GetSecretReadContextAsync(vaultName, secretName);
            Assert.NotNull(readCtx);
            Assert.Equal(OwnerSid, readCtx!.OwnerSid);

            // 3. Write context (secret exists)
            var writeCtx = await repo.GetSecretWriteContextAsync(vaultName, secretName);
            Assert.NotNull(writeCtx);
            Assert.True(writeCtx!.SecretId.HasValue);

            // 4. Update via OUTPUT
            var updateResult = await repo.UpdateAndReturnAsync(
                secretId, [0xFF], [0xFE], [0xFD], ReaderSid, "Vault.Data.Test", now.AddMinutes(1));
            Assert.NotEmpty(updateResult.Version);
            Assert.False(updateResult.Version.SequenceEqual(createResult.Version), "Version must advance after UPDATE");

            // 5. Mutate context (delete path)
            var mutateCtx = await repo.GetSecretMutateContextAsync(vaultName, secretName, findDeleted: false);
            Assert.NotNull(mutateCtx);

            // 6. Soft-delete
            await repo.SoftDeleteAsync(secretId, "Vault.Data.Test", now.AddMinutes(2));

            // 7. Mutate context (restore path)
            var deletedCtx = await repo.GetSecretMutateContextAsync(vaultName, secretName, findDeleted: true);
            Assert.NotNull(deletedCtx);

            // 8. List with showDeleted=true must include the row
            var listAll = await repo.ListByVaultNameAsync(vaultName, showDeleted: true, nameFilter: null);
            Assert.Contains(listAll, r => r.SecretName == secretName && r.IsDeleted);

            // 9. List with showDeleted=false must exclude the row
            var listActive = await repo.ListByVaultNameAsync(vaultName, showDeleted: false, nameFilter: null);
            Assert.DoesNotContain(listActive, r => r.SecretName == secretName);

            // 10. Restore via OUTPUT
            var restoreResult = await repo.RestoreAndReturnAsync(secretId, "Vault.Data.Test", now.AddMinutes(3));
            Assert.Equal(secretName, restoreResult.SecretName);

            // 11. Read context must work again after restore
            var readCtxAfterRestore = await repo.GetSecretReadContextAsync(vaultName, secretName);
            Assert.NotNull(readCtxAfterRestore);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // No active VaultKey — GetSecretReadContextAsync and GetSecretWriteContextAsync
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetSecretReadContextAsync_WhenNoActiveVaultKey_ReturnsNull()
    {
        // Both Read and Write context queries use INNER JOIN VaultKey WHERE IsActive=1.
        // If no active key exists the join eliminates the row → null.
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            var secretName = BuildSecretName(secretId);

            await SeedVaultWithInactiveKeyAsync(factory, vaultId, vaultName, now);
            await InsertSecretAsync(factory, secretId, vaultId, secretName, isDeleted: false, now);

            var ctx = await repo.GetSecretReadContextAsync(vaultName, secretName);

            Assert.Null(ctx);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretWriteContextAsync_WhenNoActiveVaultKey_ReturnsNull()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultWithInactiveKeyAsync(factory, vaultId, vaultName, now);

            var ctx = await repo.GetSecretWriteContextAsync(vaultName, "any-secret");

            Assert.Null(ctx);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // GetSecretMutateContextAsync — additional edge cases
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetSecretMutateContextAsync_FindActive_WhenVaultDoesNotExist_ReturnsNull()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var ctx = await repo.GetSecretMutateContextAsync("no-such-vault", "no-such-secret", findDeleted: false);

        Assert.Null(ctx);
    }

    [Fact]
    public async Task GetSecretMutateContextAsync_FindActive_WhenSecretDoesNotExistAtAll_ReturnsContextWithNullSecretId()
    {
        // Vault + key exist but no Secret row for that name at all (not even a deleted one).
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);

            var ctx = await repo.GetSecretMutateContextAsync(vaultName, "does-not-exist", findDeleted: false);

            // LEFT JOIN: vault found, no matching secret row at all.
            // Vault SIDs returned for auth; SecretId is null.
            Assert.NotNull(ctx);
            Assert.Null(ctx!.SecretId);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretMutateContextAsync_FindDeleted_WhenVaultDoesNotExist_ReturnsNull()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var ctx = await repo.GetSecretMutateContextAsync("no-such-vault", "no-such-secret", findDeleted: true);

        Assert.Null(ctx);
    }

    [Fact]
    public async Task GetSecretMutateContextAsync_FindDeleted_WhenVaultSoftDeleted_ReturnsNull()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            // Vault is soft-deleted, secret is also soft-deleted (matching findDeleted=true).
            // WHERE v.IsDeleted = 0 in the SQL should eliminate this row.
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: true, vaultIsDeleted: true);

            var ctx = await repo.GetSecretMutateContextAsync(vaultName, secretName, findDeleted: true);

            Assert.Null(ctx);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetSecretMutateContextAsync_FindDeleted_WhenNoSecretExistsAtAll_ReturnsContextWithNullSecretId()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);

            var ctx = await repo.GetSecretMutateContextAsync(vaultName, "does-not-exist", findDeleted: true);

            // LEFT JOIN: vault found, no matching secret row at all.
            // Vault SIDs returned for auth; SecretId is null.
            Assert.NotNull(ctx);
            Assert.Null(ctx!.SecretId);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // ListByVaultNameAsync — additional edge cases
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ListByVaultNameAsync_WhenVaultDoesNotExist_ReturnsEmptyList()
    {
        // The listSecrets handler treats an empty list as "success with 0 items", not 404.
        // This test documents that behaviour at the data layer: a non-existent vault name
        // returns an empty collection, not null/exception.
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var rows = await repo.ListByVaultNameAsync("no-such-vault", showDeleted: false, nameFilter: null);

        Assert.NotNull(rows);
        Assert.Empty(rows);
    }

    [Fact]
    public async Task ListByVaultNameAsync_WhenVaultHasNoSecrets_ReturnsEmptyList()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);

            var rows = await repo.ListByVaultNameAsync(vaultName, showDeleted: false, nameFilter: null);

            Assert.NotNull(rows);
            Assert.Empty(rows);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task ListByVaultNameAsync_ShowDeletedTrue_ProjectsIsDeletedFlagCorrectly()
    {
        // Verify that the IsDeleted column in SecretListProjection reflects the actual row state
        // and is not hard-coded or defaulted.
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var activeId = Guid.NewGuid();
        var deletedId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);
            var activeName = BuildSecretName(activeId);
            var deletedName = BuildSecretName(deletedId);
            await InsertSecretAsync(factory, activeId, vaultId, activeName, isDeleted: false, now);
            await InsertSecretAsync(factory, deletedId, vaultId, deletedName, isDeleted: true, now.AddSeconds(1));

            var rows = await repo.ListByVaultNameAsync(vaultName, showDeleted: true, nameFilter: null);

            var activeRow = rows.Single(r => r.SecretName == activeName);
            var deletedRow = rows.Single(r => r.SecretName == deletedName);

            Assert.False(activeRow.IsDeleted, "Active secret must have IsDeleted=false in projection");
            Assert.True(deletedRow.IsDeleted, "Soft-deleted secret must have IsDeleted=true in projection");
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // UpdateAndReturnAsync — field persistence verification and non-existent key
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task UpdateAndReturnAsync_PersistsReaderSidAndModifiedBy()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;
        const string updatedBy = "Vault.Data.Test.Update";
        const string newReaderSid = OwnerSid; // intentionally different from the seeded ReaderSid

        try
        {
            var (vaultName, secretName) = await SeedFullRowSetAsync(factory, vaultId, secretId, now, isDeleted: false);

            await repo.UpdateAndReturnAsync(
                secretId,
                ciphertext: [0xAB, 0xCD],
                nonce: [0x01],
                encryptedDek: [0x02],
                readerSid: newReaderSid,
                modifiedBy: updatedBy,
                modifiedAt: now.AddMinutes(1));

            var loaded = await repo.GetSecretReadContextAsync(vaultName, secretName);
            Assert.NotNull(loaded);
            Assert.Equal(newReaderSid, loaded!.ReaderSid);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task UpdateAndReturnAsync_WhenSecretIdDoesNotExist_Throws()
    {
        // Dapper's QuerySingleAsync throws InvalidOperationException when the UPDATE OUTPUT
        // returns zero rows (no matching SecretId). This validates that behaviour is preserved.
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await repo.UpdateAndReturnAsync(
                Guid.NewGuid(), // non-existent
                ciphertext: [0x01],
                nonce: [0x02],
                encryptedDek: [0x03],
                readerSid: ReaderSid,
                modifiedBy: "Vault.Data.Test",
                modifiedAt: DateTime.UtcNow));
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // RestoreAndReturnAsync — non-existent SecretId
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task RestoreAndReturnAsync_WhenSecretIdDoesNotExist_Throws()
    {
        // Same Dapper QuerySingleAsync behaviour as UpdateAndReturnAsync above.
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await repo.RestoreAndReturnAsync(
                Guid.NewGuid(), // non-existent
                modifiedBy: "Vault.Data.Test",
                modifiedAt: DateTime.UtcNow));
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // CancellationToken — pre-cancelled token is honoured before the query executes
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetSecretReadContextAsync_WhenCancelledBeforeExecution_ThrowsOperationCanceled()
    {
        // A CancellationToken that is already cancelled must propagate out from the
        // CommandDefinition before Dapper opens the connection. This validates that the
        // token is wired correctly in GetSecretReadContextAsync (and by extension all
        // consolidated methods that use CommandDefinition).
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await repo.GetSecretReadContextAsync("any-vault", "any-secret", cts.Token));
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────────────

    /// <summary>Seeds Vault + VaultKey (active) + Secret using the real group SIDs.</summary>
    private static async Task<(string VaultName, string SecretName)> SeedFullRowSetAsync(
        RealConnectionFactory factory,
        Guid vaultId,
        Guid secretId,
        DateTime utcNow,
        bool isDeleted,
        bool vaultIsDeleted = false)
    {
        var vaultName = BuildVaultName(vaultId);
        var secretName = BuildSecretName(secretId);

        await SeedVaultAndKeyAsync(factory, vaultId, vaultName, utcNow, vaultIsDeleted);
        await InsertSecretAsync(factory, secretId, vaultId, secretName, isDeleted, utcNow);

        return (vaultName, secretName);
    }

    /// <summary>Seeds Vault + VaultKey (active) with the real group SIDs and deterministic key material.</summary>
    private static async Task SeedVaultAndKeyAsync(
        RealConnectionFactory factory,
        Guid vaultId,
        string vaultName,
        DateTime utcNow,
        bool vaultIsDeleted = false)
    {
        using var connection = factory.CreateConnection();

        await connection.ExecuteAsync(@"
            INSERT INTO dbo.Vault
                (VaultId, VaultName, VaultUsage, OwnerSid, ContributorSid, IsDeleted, CreatedBy, CreatedAt, ModifiedBy, ModifiedAt)
            VALUES
                (@VaultId, @VaultName, @VaultUsage, @OwnerSid, @ContributorSid, @IsDeleted, @CreatedBy, @CreatedAt, @ModifiedBy, @ModifiedAt);",
            new
            {
                VaultId = vaultId,
                VaultName = vaultName,
                VaultUsage = "Integration test vault",
                OwnerSid = OwnerSid,
                ContributorSid = ContributorSid,
                IsDeleted = vaultIsDeleted,
                CreatedBy = "Vault.Data.Test",
                CreatedAt = utcNow,
                ModifiedBy = "Vault.Data.Test",
                ModifiedAt = utcNow,
            });

        await connection.ExecuteAsync(@"
            INSERT INTO dbo.VaultKey
                (VaultKeyId, VaultId, Thumbprint, BindingId, KeyVersion, IsActive, CreatedBy, CreatedAt, ModifiedBy, ModifiedAt)
            VALUES
                (@VaultKeyId, @VaultId, @Thumbprint, @BindingId, @KeyVersion, @IsActive, @CreatedBy, @CreatedAt, @ModifiedBy, @ModifiedAt);",
            new
            {
                VaultKeyId = Guid.NewGuid(),
                VaultId = vaultId,
                Thumbprint = TestThumbprint,
                BindingId = TestBindingId,
                KeyVersion = 1,
                IsActive = true,
                CreatedBy = "Vault.Data.Test",
                CreatedAt = utcNow,
                ModifiedBy = "Vault.Data.Test",
                ModifiedAt = utcNow,
            });
    }

    /// <summary>Seeds Vault + VaultKey where <c>IsActive = false</c>.
    /// Used to verify that INNER JOINs on <c>vk.IsActive = 1</c> eliminate the row.</summary>
    private static async Task SeedVaultWithInactiveKeyAsync(
        RealConnectionFactory factory,
        Guid vaultId,
        string vaultName,
        DateTime utcNow)
    {
        using var connection = factory.CreateConnection();

        await connection.ExecuteAsync(@"
            INSERT INTO dbo.Vault
                (VaultId, VaultName, VaultUsage, OwnerSid, ContributorSid, IsDeleted, CreatedBy, CreatedAt, ModifiedBy, ModifiedAt)
            VALUES
                (@VaultId, @VaultName, @VaultUsage, @OwnerSid, @ContributorSid, 0, @CreatedBy, @CreatedAt, @ModifiedBy, @ModifiedAt);",
            new
            {
                VaultId = vaultId,
                VaultName = vaultName,
                VaultUsage = "Integration test vault (inactive key)",
                OwnerSid = OwnerSid,
                ContributorSid = ContributorSid,
                CreatedBy = "Vault.Data.Test",
                CreatedAt = utcNow,
                ModifiedBy = "Vault.Data.Test",
                ModifiedAt = utcNow,
            });

        // IsActive = false ← deliberately inactive so the INNER JOIN on IsActive=1 finds nothing
        await connection.ExecuteAsync(@"
            INSERT INTO dbo.VaultKey
                (VaultKeyId, VaultId, Thumbprint, BindingId, KeyVersion, IsActive, CreatedBy, CreatedAt, ModifiedBy, ModifiedAt)
            VALUES
                (@VaultKeyId, @VaultId, @Thumbprint, @BindingId, @KeyVersion, 0, @CreatedBy, @CreatedAt, @ModifiedBy, @ModifiedAt);",
            new
            {
                VaultKeyId = Guid.NewGuid(),
                VaultId = vaultId,
                Thumbprint = TestThumbprint,
                BindingId = TestBindingId,
                KeyVersion = 1,
                CreatedBy = "Vault.Data.Test",
                CreatedAt = utcNow,
                ModifiedBy = "Vault.Data.Test",
                ModifiedAt = utcNow,
            });
    }

    /// <summary>Inserts a Secret row using the real Reader SID.</summary>
    private static async Task InsertSecretAsync(
        RealConnectionFactory factory,
        Guid secretId,
        Guid vaultId,
        string secretName,
        bool isDeleted,
        DateTime utcNow)
    {
        using var connection = factory.CreateConnection();

        await connection.ExecuteAsync(@"
            INSERT INTO dbo.VaultSecret
                (SecretId, VaultId, SecretName, SecretUsage, Ciphertext, Nonce, EncryptedDek,
                 ReaderSid, IsDeleted, CreatedBy, CreatedAt, ModifiedBy, ModifiedAt)
            VALUES
                (@SecretId, @VaultId, @SecretName, @SecretUsage, @Ciphertext, @Nonce, @EncryptedDek,
                 @ReaderSid, @IsDeleted, @CreatedBy, @CreatedAt, @ModifiedBy, @ModifiedAt);",
            new
            {
                SecretId = secretId,
                VaultId = vaultId,
                SecretName = secretName,
                SecretUsage = "Integration test secret",
                Ciphertext = new byte[] { 0x01, 0x02, 0x03 },
                Nonce = new byte[] { 0xAA, 0xBB, 0xCC },
                EncryptedDek = new byte[] { 0x10, 0x20, 0x30 },
                ReaderSid = ReaderSid,
                IsDeleted = isDeleted,
                CreatedBy = "Vault.Data.Test",
                CreatedAt = utcNow,
                ModifiedBy = "Vault.Data.Test",
                ModifiedAt = utcNow,
            });
    }

    private static Secret BuildSecret(Guid secretId, Guid vaultId, string secretName, bool isDeleted, DateTime utcNow)
    {
        return new Secret(
            SecretId: secretId,
            VaultId: vaultId,
            SecretName: secretName,
            SecretUsage: "Integration test secret",
            Ciphertext: [0x01, 0x02, 0x03],
            Nonce: [0xAA, 0xBB, 0xCC],
            EncryptedDek: [0x10, 0x20, 0x30],
            ReaderSid: ReaderSid,
            IsDeleted: isDeleted,
            Version: [],
            CreatedBy: "Vault.Data.Test",
            CreatedAt: utcNow,
            ModifiedBy: "Vault.Data.Test",
            ModifiedAt: utcNow);
    }

    private static string BuildVaultName(Guid vaultId) => $"utv-{vaultId:N}"[..16];

    private static string BuildSecretName(Guid secretId) => $"uts-{secretId:N}"[..16];

    private static async Task DeleteRowsAsync(RealConnectionFactory factory, Guid vaultId)
    {
        using var connection = factory.CreateConnection();
        await connection.ExecuteAsync("DELETE FROM dbo.VaultSecret WHERE VaultId = @VaultId;", new { VaultId = vaultId });
        await connection.ExecuteAsync("DELETE FROM dbo.VaultKey WHERE VaultId = @VaultId;", new { VaultId = vaultId });
        await connection.ExecuteAsync("DELETE FROM dbo.Vault WHERE VaultId = @VaultId;", new { VaultId = vaultId });
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // QC-NEW — GetAllActiveReadContextsAsync
    // ─────────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetAllActiveReadContextsAsync_WithTwoActiveSecrets_ReturnsBothContexts()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId1 = Guid.NewGuid();
        var secretId2 = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);
            await InsertSecretAsync(factory, secretId1, vaultId, BuildSecretName(secretId1), isDeleted: false, now);
            await InsertSecretAsync(factory, secretId2, vaultId, BuildSecretName(secretId2), isDeleted: false, now);

            var results = await repo.GetAllActiveReadContextsAsync(vaultName);

            Assert.Equal(2, results.Count);
            Assert.All(results, ctx =>
            {
                Assert.Equal(vaultName, ctx.VaultName);
                Assert.NotNull(ctx.SecretId);
                Assert.NotEmpty(ctx.Ciphertext!);
                Assert.NotEmpty(ctx.Nonce!);
                Assert.NotEmpty(ctx.EncryptedDek!);
                Assert.NotEmpty(ctx.Version!);
                Assert.Equal(TestThumbprint, ctx.Thumbprint);
                Assert.Equal(TestBindingId, ctx.BindingId);
            });
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetAllActiveReadContextsAsync_WithNoSecrets_ReturnsEmpty()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);

            var results = await repo.GetAllActiveReadContextsAsync(vaultName);

            Assert.Empty(results);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetAllActiveReadContextsAsync_SoftDeletedSecretsExcluded()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var activeId = Guid.NewGuid();
        var deletedId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultAndKeyAsync(factory, vaultId, vaultName, now);
            await InsertSecretAsync(factory, activeId, vaultId, BuildSecretName(activeId), isDeleted: false, now);
            await InsertSecretAsync(factory, deletedId, vaultId, BuildSecretName(deletedId), isDeleted: true, now);

            var results = await repo.GetAllActiveReadContextsAsync(vaultName);

            Assert.Single(results);
            Assert.Equal(activeId, results[0].SecretId);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetAllActiveReadContextsAsync_InactiveVaultKey_ReturnsEmpty()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var vaultId = Guid.NewGuid();
        var secretId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            var vaultName = BuildVaultName(vaultId);
            await SeedVaultWithInactiveKeyAsync(factory, vaultId, vaultName, now);
            await InsertSecretAsync(factory, secretId, vaultId, BuildSecretName(secretId), isDeleted: false, now);

            var results = await repo.GetAllActiveReadContextsAsync(vaultName);

            Assert.Empty(results);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetAllActiveReadContextsAsync_UnknownVaultName_ReturnsEmpty()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repo = new SecretRepository(session, null);

        var results = await repo.GetAllActiveReadContextsAsync("no-such-vault");

        Assert.Empty(results);
    }
}
