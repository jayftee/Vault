// <copyright file="VaultRepositoryTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Dapper;
using Vault.Data.Repositories;
using Vault.Data.Sessions;
using Vault.Data.Test.TestHelpers;
using Xunit;

namespace Vault.Data.Test.Repositories;

/// <summary>
/// Contains tests for the <see cref="VaultRepository"/> class.
/// </summary>
public class VaultRepositoryTests
{
    [Fact]
    public void Constructor_Allows_Null_LoggerFactory()
    {
        var cf = new FakeDbSession();

        var repo = new VaultRepository(cf, null);

        Assert.NotNull(repo);
    }

    [Fact]
    public async Task CreateAsync_ThenGetByNameAsync_ReturnsCreatedVault()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repository = new VaultRepository(session, null);
        var vaultId = Guid.NewGuid();
        var vault = BuildVault(vaultId, BuildVaultName(vaultId), isDeleted: false, DateTime.UtcNow);

        try
        {
            await repository.CreateAsync(vault);

            var loaded = await repository.GetByNameAsync(vault.VaultName);

            Assert.NotNull(loaded);
            Assert.Equal(vault.VaultId, loaded!.VaultId);
            Assert.Equal(vault.VaultName, loaded.VaultName);
            Assert.Equal(vault.VaultUsage, loaded.VaultUsage);
            Assert.Equal(vault.OwnerSid, loaded.OwnerSid);
            Assert.Equal(vault.ContributorSid, loaded.ContributorSid);
        }
        finally
        {
            await DeleteVaultRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetByNameAsync_WhenVaultDoesNotExist_ReturnsNull()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repository = new VaultRepository(session, null);

        var loaded = await repository.GetByNameAsync($"ut-missing-{Guid.NewGuid():N}");

        Assert.Null(loaded);
    }

    [Fact]
    public async Task ListAsync_OrdersByCreatedAt_AndExcludesDeleted()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repository = new VaultRepository(session, null);

        var firstId = Guid.NewGuid();
        var secondId = Guid.NewGuid();
        var deletedId = Guid.NewGuid();
        var baseTime = DateTime.UtcNow.AddMinutes(-10);

        var first = BuildVault(firstId, BuildVaultName(firstId), isDeleted: false, baseTime);
        var second = BuildVault(secondId, BuildVaultName(secondId), isDeleted: false, baseTime.AddMinutes(1));
        var deleted = BuildVault(deletedId, BuildVaultName(deletedId), isDeleted: true, baseTime.AddMinutes(2));

        try
        {
            await repository.CreateAsync(first);
            await repository.CreateAsync(second);
            await repository.CreateAsync(deleted);

            var listed = await repository.ListAsync();

            Assert.DoesNotContain(listed, v => v.VaultId == deletedId);

            var firstIndex = listed.ToList().FindIndex(v => v.VaultId == firstId);
            var secondIndex = listed.ToList().FindIndex(v => v.VaultId == secondId);

            Assert.True(firstIndex >= 0);
            Assert.True(secondIndex >= 0);
            Assert.True(firstIndex < secondIndex);
        }
        finally
        {
            await DeleteVaultRowsAsync(factory, firstId, secondId, deletedId);
        }
    }

    [Fact]
    public async Task UpdateAsync_ThenGetByNameAsync_ReturnsUpdatedFields()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repository = new VaultRepository(session, null);

        var vaultId = Guid.NewGuid();
        var createdAt = DateTime.UtcNow;
        var original = BuildVault(vaultId, BuildVaultName(vaultId), isDeleted: false, createdAt);

        try
        {
            await repository.CreateAsync(original);

            var updated = new global::Vault.Data.Models.Vault(
                vaultId,
                original.VaultName,
                "updated usage",
                "S-1-5-32-546",
                "S-1-5-32-547",
                false,
                original.CreatedBy,
                original.CreatedAt,
                "Vault.Data.Test.Update",
                createdAt.AddMinutes(1));

            await repository.UpdateAsync(updated);

            var loaded = await repository.GetByNameAsync(original.VaultName);

            Assert.NotNull(loaded);
            Assert.Equal(updated.VaultUsage, loaded!.VaultUsage);
            Assert.Equal(updated.OwnerSid, loaded.OwnerSid);
            Assert.Equal(updated.ContributorSid, loaded.ContributorSid);
            Assert.Equal(updated.ModifiedBy, loaded.ModifiedBy);
            Assert.True((loaded.ModifiedAt - updated.ModifiedAt).Duration() < TimeSpan.FromMilliseconds(10));
        }
        finally
        {
            await DeleteVaultRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task DeleteByIdAsync_RemovesVaultRow()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var repository = new VaultRepository(session, null);

        var vaultId = Guid.NewGuid();
        var vault = BuildVault(vaultId, BuildVaultName(vaultId), isDeleted: false, DateTime.UtcNow);

        await repository.CreateAsync(vault);

        await repository.DeleteByIdAsync(vaultId);

        var loaded = await repository.GetByNameAsync(vault.VaultName);

        Assert.Null(loaded);
    }

    private static global::Vault.Data.Models.Vault BuildVault(Guid vaultId, string vaultName, bool isDeleted, DateTime createdAt)
    {
        return new global::Vault.Data.Models.Vault(
            vaultId,
            vaultName,
            "test usage",
            "S-1-5-32-544",
            "S-1-5-32-545",
            isDeleted,
            "Vault.Data.Test",
            createdAt,
            "Vault.Data.Test",
            createdAt);
    }

    private static string BuildVaultName(Guid vaultId)
    {
        return $"utv-{vaultId:N}"[..16];
    }

    private static async Task DeleteVaultRowsAsync(RealConnectionFactory factory, params Guid[] vaultIds)
    {
        using var connection = factory.CreateConnection();

        foreach (var vaultId in vaultIds)
        {
            await connection.ExecuteAsync("DELETE FROM dbo.VaultKey WHERE VaultId = @VaultId;", new { VaultId = vaultId });
            await connection.ExecuteAsync("DELETE FROM dbo.Vault WHERE VaultId = @VaultId;", new { VaultId = vaultId });
        }
    }
}
