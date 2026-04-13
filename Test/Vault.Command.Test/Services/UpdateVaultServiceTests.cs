// <copyright file="UpdateVaultServiceTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;

namespace Vault.Command.Test.Services;

public class UpdateVaultServiceTests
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
        var dto = new UpdateVaultDto(name, "New usage", null);

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_WithNeitherUpdateField_ReturnsValidationError()
    {
        var service = CreateService();
        var dto = new UpdateVaultDto("my-vault", null, null);

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultDoesNotExist_ReturnsNotFound()
    {
        var service = CreateService();
        var dto = new UpdateVaultDto("nonexistent", "New usage", null);

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.NotFound, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultIsDeleted_ReturnsNotFound()
    {
        var deleted = ExistingVault() with { IsDeleted = true };
        var repo = new FakeVaultRepository([deleted]);
        var service = CreateService(repo);
        var dto = new UpdateVaultDto(deleted.VaultName, "New usage", null);

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.NotFound, result);
    }

    [Fact]
    public async Task RunAsync_WithNewVaultUsage_UpdatesUsageAndLeavesContributorSidUnchanged()
    {
        var vault = ExistingVault();
        var repo = new FakeVaultRepository([vault]);
        var service = CreateService(repo);
        var dto = new UpdateVaultDto(vault.VaultName, "Updated usage", null);

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);

        var stored = repo.Vaults[0];
        Assert.Equal("Updated usage", stored.VaultUsage);
        Assert.Equal(vault.ContributorSid, stored.ContributorSid); // unchanged
        Assert.Equal(vault.VaultName, stored.VaultName); // name never changes
        Assert.Equal(vault.OwnerSid, stored.OwnerSid); // unchanged
    }

    [Fact]
    public async Task RunAsync_WithNewContributorSid_UpdatesSidAndLeavesUsageUnchanged()
    {
        var vault = ExistingVault();
        var repo = new FakeVaultRepository([vault]);
        var service = CreateService(repo);
        var dto = new UpdateVaultDto(vault.VaultName, null, "S-1-5-32-600");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);

        var stored = repo.Vaults[0];
        Assert.Equal("S-1-5-32-600", stored.ContributorSid);
        Assert.Equal(vault.VaultUsage, stored.VaultUsage); // unchanged
    }

    [Fact]
    public async Task RunAsync_WithBothFields_UpdatesBothAndPreservesImmutableFields()
    {
        var vault = ExistingVault();
        var repo = new FakeVaultRepository([vault]);
        var service = CreateService(repo);
        var dto = new UpdateVaultDto(vault.VaultName, "New usage", "S-1-5-32-600");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);

        var stored = repo.Vaults[0];
        Assert.Equal("New usage", stored.VaultUsage);
        Assert.Equal("S-1-5-32-600", stored.ContributorSid);
        Assert.Equal(vault.VaultName, stored.VaultName); // name immutable
        Assert.Equal(vault.OwnerSid, stored.OwnerSid); // owner not updatable here
        Assert.Equal(vault.VaultId, stored.VaultId); // identity preserved
    }

    [Fact]
    public async Task RunAsync_SetsModifiedAtToApproximatelyNow()
    {
        var vault = ExistingVault();
        var repo = new FakeVaultRepository([vault]);
        var service = CreateService(repo);
        var before = DateTime.UtcNow.AddSeconds(-1);

        await service.RunAsync(new UpdateVaultDto(vault.VaultName, "Updated", null), CancellationToken.None);

        var stored = repo.Vaults[0];
        Assert.True(stored.ModifiedAt >= before);
        Assert.True(stored.ModifiedAt <= DateTime.UtcNow.AddSeconds(1));
    }

    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_ReturnsAuthorizationError()
    {
        var vault = ExistingVault();
        var service = CreateService(
            repo: new FakeVaultRepository([vault]),
            checker: new FakeOwnerGroupChecker(isMember: false));

        var result = await service.RunAsync(new UpdateVaultDto(vault.VaultName, "New usage", null), CancellationToken.None);

        Assert.Equal((int)ExitCodes.AuthorizationError, result);
    }

    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_DoesNotUpdateVault()
    {
        var vault = ExistingVault();
        var repo = new FakeVaultRepository([vault]);
        var service = CreateService(
            repo: repo,
            checker: new FakeOwnerGroupChecker(isMember: false));

        await service.RunAsync(new UpdateVaultDto(vault.VaultName, "New usage", null), CancellationToken.None);

        Assert.Equal(vault.VaultUsage, repo.Vaults[0].VaultUsage);
    }

    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_ChecksOwnerSidOfVault()
    {
        var vault = ExistingVault();
        var checker = new FakeOwnerGroupChecker(isMember: false);
        var service = CreateService(repo: new FakeVaultRepository([vault]), checker: checker);

        await service.RunAsync(new UpdateVaultDto(vault.VaultName, "New usage", null), CancellationToken.None);

        Assert.Equal(vault.OwnerSid, checker.LastCheckedSid);
    }

    [Fact]
    public async Task RunAsync_WhenOwnerGroupMember_ProceedsToUpdate()
    {
        var vault = ExistingVault();
        var repo = new FakeVaultRepository([vault]);
        var service = CreateService(
            repo: repo,
            checker: new FakeOwnerGroupChecker(isMember: true));

        var result = await service.RunAsync(new UpdateVaultDto(vault.VaultName, "New usage", null), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WhenAuditSinkThrows_StillReturnsSuccess()
    {
        var vault = ExistingVault();
        var service = new UpdateVaultService(
            new FakeVaultRepository([vault]),
            new FakeOwnerGroupChecker(),
            new FakeTransactionCoordinator(),
            new ThrowingAuditSink(),
            new FakeRequestCorrelation());

        var result = await service.RunAsync(new UpdateVaultDto(vault.VaultName, "New usage", null), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultNotFound_WritesFailureAudit()
    {
        var auditSink = new FakeAuditSink();
        var service = new UpdateVaultService(
            new FakeVaultRepository(),
            new FakeOwnerGroupChecker(),
            new FakeTransactionCoordinator(),
            auditSink,
            new FakeRequestCorrelation());

        await service.RunAsync(new UpdateVaultDto("missing-vault", "New usage", null), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.update", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal(404, entry.StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenAccessDenied_WritesFailureAudit()
    {
        var vault = ExistingVault();
        var auditSink = new FakeAuditSink();
        var service = new UpdateVaultService(
            new FakeVaultRepository([vault]),
            new FakeOwnerGroupChecker(isMember: false),
            new FakeTransactionCoordinator(),
            auditSink,
            new FakeRequestCorrelation());

        await service.RunAsync(new UpdateVaultDto(vault.VaultName, "New usage", null), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.update", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal(403, entry.StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenUpdateSucceeds_CommitsTransaction()
    {
        var vault = ExistingVault();
        var tx = new FakeTransactionCoordinator();
        var service = new UpdateVaultService(
            new FakeVaultRepository([vault]),
            new FakeOwnerGroupChecker(),
            tx,
            new FakeAuditSink(),
            new FakeRequestCorrelation());

        await service.RunAsync(new UpdateVaultDto(vault.VaultName, "New usage", null), CancellationToken.None);

        Assert.Equal(1, tx.Commits);
        Assert.Equal(0, tx.Rollbacks);
    }

    [Fact]
    public async Task RunAsync_WhenUpdateSucceeds_ForwardsCancellationTokenToUpdateAsync()
    {
        var vault = ExistingVault();
        var repo = new FakeVaultRepository([vault]);
        var cts = new CancellationTokenSource();
        var service = CreateService(repo);

        await service.RunAsync(new UpdateVaultDto(vault.VaultName, "New usage", null), cts.Token);

        Assert.Equal(cts.Token, repo.LastUpdateCancellationToken);
    }

    private static UpdateVaultService CreateService(
        FakeVaultRepository? repo = null,
        FakeOwnerGroupChecker? checker = null) =>
        new(
            repo ?? new FakeVaultRepository(),
            checker ?? new FakeOwnerGroupChecker(),
            new FakeTransactionCoordinator(),
            new FakeAuditSink(),
            new FakeRequestCorrelation());

    private static Vault.Data.Models.Vault ExistingVault(string name = "my-vault") =>
        new(
            Guid.NewGuid(),
            name,
            "Original usage",
            "S-1-5-32-544",
            "S-1-5-32-545",
            false,
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);
}
