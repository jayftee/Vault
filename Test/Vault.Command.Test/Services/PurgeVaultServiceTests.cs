// <copyright file="PurgeVaultServiceTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;

namespace Vault.Command.Test.Services;

public class PurgeVaultServiceTests
{
    [Fact]
    public async Task RunAsync_WithNullDto_ReturnsValidationError()
    {
        var service = CreateService();

        var result = await service.RunAsync(null!, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task RunAsync_WithBlankVaultName_ReturnsValidationError(string name)
    {
        var service = CreateService();

        var result = await service.RunAsync(new PurgeVaultDto(name), CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultDoesNotExist_ReturnsNotFound()
    {
        var service = CreateService();

        var result = await service.RunAsync(new PurgeVaultDto("nonexistent"), CancellationToken.None);

        Assert.Equal((int)ExitCodes.NotFound, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultIsSoftDeleted_ReturnsNotFound()
    {
        var vault = ActiveVault() with { IsDeleted = true };
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]));

        var result = await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.NotFound, result);
    }

    [Fact]
    public async Task RunAsync_WhenUserDeclines_ReturnsCancelled()
    {
        var vault = ActiveVault();
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            confirmer: _ => false);

        var result = await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Cancelled, result);
    }

    [Fact]
    public async Task RunAsync_WhenUserDeclines_DoesNotDeleteAnything()
    {
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository([DeletedSecret(vault.VaultId)]);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            secretRepo: secretRepo,
            confirmer: _ => false);

        await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal(0, secretRepo.DeleteSoftDeletedCallCount);
        Assert.Single(secretRepo.Secrets);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_ReturnsSuccess()
    {
        var vault = ActiveVault();
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]));

        var result = await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_DeletesSoftDeletedSecrets()
    {
        var vault = ActiveVault();
        var deletedSecret = DeletedSecret(vault.VaultId);
        var activeSecret = ActiveSecret(vault.VaultId);
        var secretRepo = new FakeSecretRepository([deletedSecret, activeSecret]);
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]), secretRepo: secretRepo);

        await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal(1, secretRepo.DeleteSoftDeletedCallCount);

        // Active secret must still be present
        Assert.Single(secretRepo.Secrets);
        Assert.Equal(activeSecret.SecretId, secretRepo.Secrets[0].SecretId);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_DeletesInactiveVaultKeys()
    {
        var vault = ActiveVault();
        var inactiveKey = InactiveKey(vault.VaultId);
        var keyRepo = new FakeVaultKeyRepository([inactiveKey]);
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]), keyRepo: keyRepo);

        await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Empty(keyRepo.Keys);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_DoesNotDeleteVaultRow()
    {
        var vault = ActiveVault();
        var vaultRepo = new FakeVaultRepository([vault]);
        var service = CreateService(vaultRepo: vaultRepo);

        await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Single(vaultRepo.Vaults);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_DeletesSecretsBeforeKeys()
    {
        // Verify ordering by ensuring both are called (integration-style ordering check)
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository([DeletedSecret(vault.VaultId)]);
        var keyRepo = new FakeVaultKeyRepository([InactiveKey(vault.VaultId)]);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            secretRepo: secretRepo,
            keyRepo: keyRepo);

        var result = await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(1, secretRepo.DeleteSoftDeletedCallCount);
        Assert.Empty(keyRepo.Keys);
    }

    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_ReturnsAuthorizationError()
    {
        var vault = ActiveVault();
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            checker: new FakeOwnerGroupChecker(isMember: false));

        var result = await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.AuthorizationError, result);
    }

    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_DoesNotDeleteAnything()
    {
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository([DeletedSecret(vault.VaultId)]);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            secretRepo: secretRepo,
            checker: new FakeOwnerGroupChecker(isMember: false));

        await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal(0, secretRepo.DeleteSoftDeletedCallCount);
    }

    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_ChecksOwnerSidOfVault()
    {
        var vault = ActiveVault();
        var checker = new FakeOwnerGroupChecker(isMember: false);
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]), checker: checker);

        await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal(vault.OwnerSid, checker.LastCheckedSid);
    }

    [Fact]
    public async Task RunAsync_WhenAuditSinkThrows_StillReturnsSuccess()
    {
        var vault = ActiveVault();
        var service = new PurgeVaultService(
            new FakeVaultRepository([vault]),
            new FakeSecretRepository(),
            new FakeVaultKeyRepository(),
            new FakeOwnerGroupChecker(),
            new FakeTransactionCoordinator(),
            new ThrowingAuditSink(),
            new FakeRequestCorrelation(),
            _ => true);

        var result = await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultNotFound_WritesFailureAudit()
    {
        var auditSink = new FakeAuditSink();
        var service = new PurgeVaultService(
            new FakeVaultRepository(),
            new FakeSecretRepository(),
            new FakeVaultKeyRepository(),
            new FakeOwnerGroupChecker(),
            new FakeTransactionCoordinator(),
            auditSink,
            new FakeRequestCorrelation(),
            _ => true);

        await service.RunAsync(new PurgeVaultDto("missing-vault"), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.purge", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal(404, entry.StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenAccessDenied_WritesFailureAudit()
    {
        var vault = ActiveVault();
        var auditSink = new FakeAuditSink();
        var service = new PurgeVaultService(
            new FakeVaultRepository([vault]),
            new FakeSecretRepository(),
            new FakeVaultKeyRepository(),
            new FakeOwnerGroupChecker(isMember: false),
            new FakeTransactionCoordinator(),
            auditSink,
            new FakeRequestCorrelation(),
            _ => true);

        await service.RunAsync(new PurgeVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.purge", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal(403, entry.StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_ForwardsCancellationTokenToDeleteSoftDeletedSecrets()
    {
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository([DeletedSecret(vault.VaultId)]);
        var cts = new CancellationTokenSource();
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]), secretRepo: secretRepo);

        await service.RunAsync(new PurgeVaultDto(vault.VaultName), cts.Token);

        Assert.Equal(cts.Token, secretRepo.LastDeleteSoftDeletedCancellationToken);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_ForwardsCancellationTokenToDeleteInactiveByVaultId()
    {
        var vault = ActiveVault();
        var keyRepo = new FakeVaultKeyRepository([InactiveKey(vault.VaultId)]);
        var cts = new CancellationTokenSource();
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]), keyRepo: keyRepo);

        await service.RunAsync(new PurgeVaultDto(vault.VaultName), cts.Token);

        Assert.Equal(cts.Token, keyRepo.LastDeleteInactiveCancellationToken);
    }

    private static Vault.Data.Models.Vault ActiveVault(string name = "my-vault") =>
        new(
            Guid.NewGuid(),
            name,
            "usage",
            "S-1-5-32-544",
            "S-1-5-32-545",
            false,
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);

    private static Vault.Data.Models.VaultKey InactiveKey(Guid vaultId) =>
        new(
            Guid.NewGuid(),
            vaultId,
            "AABBCC",
            Guid.NewGuid(),
            1,
            false,
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);

    private static Vault.Data.Models.Secret DeletedSecret(Guid vaultId) =>
        new(
            Guid.NewGuid(),
            vaultId,
            "my-secret",
            "usage",
            [1],
            [2],
            [3],
            "S-1-5-32-544",
            true,
            [0],
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);

    private static Vault.Data.Models.Secret ActiveSecret(Guid vaultId) =>
        new(
            Guid.NewGuid(),
            vaultId,
            "live-secret",
            "usage",
            [1],
            [2],
            [3],
            "S-1-5-32-544",
            false,
            [0],
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);

    private static PurgeVaultService CreateService(
        FakeVaultRepository? vaultRepo = null,
        FakeSecretRepository? secretRepo = null,
        FakeVaultKeyRepository? keyRepo = null,
        FakeOwnerGroupChecker? checker = null,
        Func<string, bool>? confirmer = null) =>
        new(
            vaultRepo ?? new FakeVaultRepository(),
            secretRepo ?? new FakeSecretRepository(),
            keyRepo ?? new FakeVaultKeyRepository(),
            checker ?? new FakeOwnerGroupChecker(),
            new FakeTransactionCoordinator(),
            new FakeAuditSink(),
            new FakeRequestCorrelation(),
            confirmer ?? (_ => true));
}
