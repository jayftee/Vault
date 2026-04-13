// <copyright file="DeleteVaultServiceTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;

namespace Vault.Command.Test.Services;

public class DeleteVaultServiceTests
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

        var result = await service.RunAsync(new DeleteVaultDto(name), CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultDoesNotExist_ReturnsNotFound()
    {
        var service = CreateService();

        var result = await service.RunAsync(new DeleteVaultDto("nonexistent"), CancellationToken.None);

        Assert.Equal((int)ExitCodes.NotFound, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultIsSoftDeleted_ReturnsNotFound()
    {
        var vault = ActiveVault() with { IsDeleted = true };
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]));

        var result = await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.NotFound, result);
    }

    [Fact]
    public async Task RunAsync_WhenUserDeclines_ReturnsCancelled()
    {
        var vault = ActiveVault();
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            confirmer: _ => false);

        var result = await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Cancelled, result);
    }

    [Fact]
    public async Task RunAsync_WhenUserDeclines_DoesNotDeleteAnything()
    {
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository([AnySecret(vault.VaultId)]);
        var vaultRepo = new FakeVaultRepository([vault]);
        var service = CreateService(
            vaultRepo: vaultRepo,
            secretRepo: secretRepo,
            confirmer: _ => false);

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal(0, secretRepo.DeleteByVaultIdCallCount);
        Assert.Single(vaultRepo.Vaults);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_ReturnsSuccess()
    {
        var vault = ActiveVault();
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]));

        var result = await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_DeletesAllSecrets()
    {
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository([AnySecret(vault.VaultId), AnySecret(vault.VaultId)]);
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]), secretRepo: secretRepo);

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal(1, secretRepo.DeleteByVaultIdCallCount);
        Assert.Empty(secretRepo.Secrets);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_DeletesAllVaultKeys()
    {
        var vault = ActiveVault();
        var keyRepo = new FakeVaultKeyRepository([AnyKey(vault.VaultId)]);
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]), keyRepo: keyRepo);

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Empty(keyRepo.Keys);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_DeletesVaultRow()
    {
        var vault = ActiveVault();
        var vaultRepo = new FakeVaultRepository([vault]);
        var service = CreateService(vaultRepo: vaultRepo);

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Empty(vaultRepo.Vaults);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_DeletesInOrder_SecretsKeysVault()
    {
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository([AnySecret(vault.VaultId)]);
        var keyRepo = new FakeVaultKeyRepository([AnyKey(vault.VaultId)]);
        var vaultRepo = new FakeVaultRepository([vault]);
        var service = CreateService(vaultRepo: vaultRepo, secretRepo: secretRepo, keyRepo: keyRepo);

        var result = await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(1, secretRepo.DeleteByVaultIdCallCount);
        Assert.Empty(secretRepo.Secrets);
        Assert.Empty(keyRepo.Keys);
        Assert.Empty(vaultRepo.Vaults);
    }

    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_ReturnsAuthorizationError()
    {
        var vault = ActiveVault();
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            checker: new FakeOwnerGroupChecker(isMember: false));

        var result = await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.AuthorizationError, result);
    }

    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_DoesNotDeleteAnything()
    {
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository([AnySecret(vault.VaultId)]);
        var vaultRepo = new FakeVaultRepository([vault]);
        var service = CreateService(
            vaultRepo: vaultRepo,
            secretRepo: secretRepo,
            checker: new FakeOwnerGroupChecker(isMember: false));

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal(0, secretRepo.DeleteByVaultIdCallCount);
        Assert.Single(vaultRepo.Vaults);
    }

    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_ChecksOwnerSidOfVault()
    {
        var vault = ActiveVault();
        var checker = new FakeOwnerGroupChecker(isMember: false);
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]), checker: checker);

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal(vault.OwnerSid, checker.LastCheckedSid);
    }

    [Fact]
    public async Task RunAsync_WhenAuditSinkThrows_StillReturnsSuccess()
    {
        var vault = ActiveVault();
        var service = new DeleteVaultService(
            new FakeVaultRepository([vault]),
            new FakeSecretRepository(),
            new FakeVaultKeyRepository(),
            new FakeOwnerGroupChecker(),
            new FakeTransactionCoordinator(),
            new ThrowingAuditSink(),
            new FakeRequestCorrelation(),
            _ => true);

        var result = await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultNotFound_WritesFailureAudit()
    {
        var auditSink = new FakeAuditSink();
        var service = new DeleteVaultService(
            new FakeVaultRepository(),
            new FakeSecretRepository(),
            new FakeVaultKeyRepository(),
            new FakeOwnerGroupChecker(),
            new FakeTransactionCoordinator(),
            auditSink,
            new FakeRequestCorrelation(),
            _ => true);

        await service.RunAsync(new DeleteVaultDto("missing-vault"), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.delete", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal(404, entry.StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenAccessDenied_WritesFailureAudit()
    {
        var vault = ActiveVault();
        var auditSink = new FakeAuditSink();
        var service = new DeleteVaultService(
            new FakeVaultRepository([vault]),
            new FakeSecretRepository(),
            new FakeVaultKeyRepository(),
            new FakeOwnerGroupChecker(isMember: false),
            new FakeTransactionCoordinator(),
            auditSink,
            new FakeRequestCorrelation(),
            _ => true);

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.delete", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal(403, entry.StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_ForwardsCancellationTokenToDeleteByVaultId()
    {
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository([AnySecret(vault.VaultId)]);
        var cts = new CancellationTokenSource();
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]), secretRepo: secretRepo);

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), cts.Token);

        Assert.Equal(cts.Token, secretRepo.LastDeleteByVaultIdCancellationToken);
    }

    [Fact]
    public async Task RunAsync_ForwardsCancellationTokenToGetByNameAsync()
    {
        var vault = ActiveVault();
        var vaultRepo = new FakeVaultRepository([vault]);
        var cts = new CancellationTokenSource();
        var service = CreateService(vaultRepo: vaultRepo);

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), cts.Token);

        Assert.Equal(cts.Token, vaultRepo.LastGetByNameCancellationToken);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_ForwardsCancellationTokenToDeleteByIdAsync()
    {
        var vault = ActiveVault();
        var vaultRepo = new FakeVaultRepository([vault]);
        var cts = new CancellationTokenSource();
        var service = CreateService(vaultRepo: vaultRepo);

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), cts.Token);

        Assert.Equal(cts.Token, vaultRepo.LastDeleteByIdCancellationToken);
    }

    [Fact]
    public async Task RunAsync_WhenUserConfirms_ForwardsCancellationTokenToKeyDeleteByVaultId()
    {
        var vault = ActiveVault();
        var keyRepo = new FakeVaultKeyRepository([AnyKey(vault.VaultId)]);
        var cts = new CancellationTokenSource();
        var service = CreateService(vaultRepo: new FakeVaultRepository([vault]), keyRepo: keyRepo);

        await service.RunAsync(new DeleteVaultDto(vault.VaultName), cts.Token);

        Assert.Equal(cts.Token, keyRepo.LastDeleteByVaultIdCancellationToken);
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

    private static Vault.Data.Models.VaultKey AnyKey(Guid vaultId) =>
        new(
            Guid.NewGuid(),
            vaultId,
            "AABBCC",
            Guid.NewGuid(),
            1,
            true,
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);

    private static Vault.Data.Models.Secret AnySecret(Guid vaultId) =>
        new(
            Guid.NewGuid(),
            vaultId,
            "my-secret",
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

    private static DeleteVaultService CreateService(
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
