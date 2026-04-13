using Dapper;
using Vault.Data.Repositories;
using Vault.Data.Sessions;
using Vault.Data.Test.TestHelpers;

namespace Vault.Data.Test.Repositories;

public class VaultKeyRepositoryTests
{
    [Fact]
    public void Constructor_Allows_Null_LoggerFactory()
    {
        var cf = new FakeDbSession();
        var repo = new VaultKeyRepository(cf, null);
        Assert.NotNull(repo);
    }

    [Fact]
    public async Task GetActiveKeyAsync_ReturnsActiveKey_WhenOneIsActive()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var vaultRepository = new VaultRepository(session, null);
        var keyRepository = new VaultKeyRepository(session, null);

        var vaultId = Guid.NewGuid();
        var activeId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            await vaultRepository.CreateAsync(BuildVault(vaultId, BuildVaultName(vaultId), now));
            await keyRepository.CreateAsync(BuildKey(Guid.NewGuid(), vaultId, isActive: false, keyVersion: 1, now));
            await keyRepository.CreateAsync(BuildKey(activeId, vaultId, isActive: true, keyVersion: 2, now.AddMinutes(1)));

            var result = await keyRepository.GetActiveKeyAsync(vaultId);

            Assert.NotNull(result);
            Assert.Equal(activeId, result!.VaultKeyId);
            Assert.True(result.IsActive);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task GetActiveKeyAsync_ReturnsNull_WhenNoActiveKeyExists()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var vaultRepository = new VaultRepository(session, null);
        var keyRepository = new VaultKeyRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            await vaultRepository.CreateAsync(BuildVault(vaultId, BuildVaultName(vaultId), now));
            await keyRepository.CreateAsync(BuildKey(Guid.NewGuid(), vaultId, isActive: false, keyVersion: 1, now));

            var result = await keyRepository.GetActiveKeyAsync(vaultId);

            Assert.Null(result);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task ActivateKeyAsync_SetsIsActiveTrue()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var vaultRepository = new VaultRepository(session, null);
        var keyRepository = new VaultKeyRepository(session, null);

        var vaultId = Guid.NewGuid();
        var keyId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            await vaultRepository.CreateAsync(BuildVault(vaultId, BuildVaultName(vaultId), now));
            await keyRepository.CreateAsync(BuildKey(keyId, vaultId, isActive: false, keyVersion: 1, now));

            await keyRepository.ActivateKeyAsync(keyId, "Vault.Data.Test", now.AddMinutes(1));

            using var connection = factory.CreateConnection();
            var isActive = await connection.QuerySingleAsync<bool>(
                "SELECT IsActive FROM dbo.VaultKey WHERE VaultKeyId = @VaultKeyId;",
                new { VaultKeyId = keyId });

            Assert.True(isActive);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task DeactivateKeyAsync_SetsIsActiveFalse()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var vaultRepository = new VaultRepository(session, null);
        var keyRepository = new VaultKeyRepository(session, null);

        var vaultId = Guid.NewGuid();
        var keyId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            await vaultRepository.CreateAsync(BuildVault(vaultId, BuildVaultName(vaultId), now));
            await keyRepository.CreateAsync(BuildKey(keyId, vaultId, isActive: true, keyVersion: 1, now));

            await keyRepository.DeactivateKeyAsync(keyId, "Vault.Data.Test", now.AddMinutes(1));

            using var connection = factory.CreateConnection();
            var isActive = await connection.QuerySingleAsync<bool>(
                "SELECT IsActive FROM dbo.VaultKey WHERE VaultKeyId = @VaultKeyId;",
                new { VaultKeyId = keyId });

            Assert.False(isActive);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task DeleteInactiveByVaultIdAsync_RemovesOnlyInactiveRows()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var vaultRepository = new VaultRepository(session, null);
        var keyRepository = new VaultKeyRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;
        var activeId = Guid.NewGuid();

        try
        {
            await vaultRepository.CreateAsync(BuildVault(vaultId, BuildVaultName(vaultId), now));
            await keyRepository.CreateAsync(BuildKey(Guid.NewGuid(), vaultId, isActive: false, keyVersion: 1, now));
            await keyRepository.CreateAsync(BuildKey(activeId, vaultId, isActive: true, keyVersion: 2, now.AddMinutes(1)));

            await keyRepository.DeleteInactiveByVaultIdAsync(vaultId);

            var totalCount = await CountAllKeysByVaultAsync(factory, vaultId);
            var inactiveCount = await CountKeysByVaultAsync(factory, vaultId, isActive: false);

            Assert.Equal(1, totalCount);
            Assert.Equal(0, inactiveCount);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    [Fact]
    public async Task DeleteByVaultIdAsync_RemovesAllRows()
    {
        var connectionString = ConfigHelper.GetVaultConnectionString();
        Assert.False(string.IsNullOrWhiteSpace(connectionString));

        var factory = new RealConnectionFactory(connectionString);
        var session = new SqlDbSession(factory);
        var vaultRepository = new VaultRepository(session, null);
        var keyRepository = new VaultKeyRepository(session, null);

        var vaultId = Guid.NewGuid();
        var now = DateTime.UtcNow;

        try
        {
            await vaultRepository.CreateAsync(BuildVault(vaultId, BuildVaultName(vaultId), now));
            await keyRepository.CreateAsync(BuildKey(Guid.NewGuid(), vaultId, isActive: false, keyVersion: 1, now));
            await keyRepository.CreateAsync(BuildKey(Guid.NewGuid(), vaultId, isActive: true, keyVersion: 2, now.AddMinutes(1)));

            await keyRepository.DeleteByVaultIdAsync(vaultId);

            var totalCount = await CountAllKeysByVaultAsync(factory, vaultId);

            Assert.Equal(0, totalCount);
        }
        finally
        {
            await DeleteRowsAsync(factory, vaultId);
        }
    }

    private static global::Vault.Data.Models.Vault BuildVault(Guid vaultId, string vaultName, DateTime utcNow)
    {
        return new global::Vault.Data.Models.Vault(
            vaultId,
            vaultName,
            "test usage",
            "S-1-5-32-544",
            "S-1-5-32-545",
            false,
            "Vault.Data.Test",
            utcNow,
            "Vault.Data.Test",
            utcNow);
    }

    private static string BuildVaultName(Guid vaultId)
    {
        return $"utv-{vaultId:N}"[..16];
    }

    private static global::Vault.Data.Models.VaultKey BuildKey(Guid keyId, Guid vaultId, bool isActive, int keyVersion, DateTime utcNow)
    {
        return new global::Vault.Data.Models.VaultKey(
            keyId,
            vaultId,
            Convert.ToHexString(Guid.NewGuid().ToByteArray()).PadRight(40, 'A')[..40],
            Guid.NewGuid(),
            keyVersion,
            isActive,
            "Vault.Data.Test",
            utcNow,
            "Vault.Data.Test",
            utcNow);
    }

    private static async Task DeleteRowsAsync(RealConnectionFactory factory, Guid vaultId)
    {
        using var connection = factory.CreateConnection();

        await connection.ExecuteAsync("DELETE FROM dbo.VaultKey WHERE VaultId = @VaultId;", new { VaultId = vaultId });
        await connection.ExecuteAsync("DELETE FROM dbo.Vault WHERE VaultId = @VaultId;", new { VaultId = vaultId });
    }

    private static async Task<int> CountKeysByVaultAsync(RealConnectionFactory factory, Guid vaultId, bool isActive)
    {
        using var connection = factory.CreateConnection();

        return await connection.QuerySingleAsync<int>(
            "SELECT COUNT(1) FROM dbo.VaultKey WHERE VaultId = @VaultId AND IsActive = @IsActive;",
            new { VaultId = vaultId, IsActive = isActive });
    }

    private static async Task<int> CountAllKeysByVaultAsync(RealConnectionFactory factory, Guid vaultId)
    {
        using var connection = factory.CreateConnection();

        return await connection.QuerySingleAsync<int>(
            "SELECT COUNT(1) FROM dbo.VaultKey WHERE VaultId = @VaultId;",
            new { VaultId = vaultId });
    }
}
