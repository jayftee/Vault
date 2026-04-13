// <copyright file="CreateVaultServiceTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;
using Vault.Core.Contracts.Cqrs;
using Vault.Data.Models;

namespace Vault.Command.Test.Services;

public class CreateVaultServiceTests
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
        var dto = new CreateVaultDto(name, "usage", "S-1-5-32-544", "S-1-5-32-545");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("ab")] // 2 chars — below minimum of 3
    [InlineData("a")] // 1 char
    public async Task RunAsync_WithTooShortVaultName_ReturnsValidationError(string name)
    {
        var service = CreateService();
        var dto = new CreateVaultDto(name, "usage", "S-1-5-32-544", "S-1-5-32-545");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_WithTooLongVaultName_ReturnsValidationError()
    {
        var service = CreateService();
        var name = new string('a', 25); // 25 chars — above maximum of 24
        var dto = new CreateVaultDto(name, "usage", "S-1-5-32-544", "S-1-5-32-545");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("ab1")] // 3-char minimum
    [InlineData("abcdefghijklmnopqrstuvwx")] // 24-char maximum
    public async Task RunAsync_WithBoundaryLengthVaultName_ReturnsSuccess(string vaultName)
    {
        var vaultRepo = new FakeVaultRepository();
        var service = CreateService(vaultRepo);
        var dto = ValidDto(vaultName);

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Single(vaultRepo.Vaults);
        Assert.Equal(vaultName, vaultRepo.Vaults[0].VaultName);
    }

    [Fact]
    public async Task RunAsync_WithConsecutiveHyphens_ReturnsValidationError()
    {
        var service = CreateService();
        var dto = new CreateVaultDto("my--vault", "usage", "S-1-5-32-544", "S-1-5-32-545");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("1my-vault")] // starts with digit
    [InlineData("-my-vault")] // starts with hyphen
    public async Task RunAsync_WithVaultNameNotStartingWithLetter_ReturnsValidationError(string name)
    {
        var service = CreateService();
        var dto = new CreateVaultDto(name, "usage", "S-1-5-32-544", "S-1-5-32-545");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("my-vault-")] // ends with hyphen
    [InlineData("my_vault")] // underscore not allowed
    [InlineData("my vault")] // space not allowed
    public async Task RunAsync_WithInvalidVaultNameCharacters_ReturnsValidationError(string name)
    {
        var service = CreateService();
        var dto = new CreateVaultDto(name, "usage", "S-1-5-32-544", "S-1-5-32-545");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task RunAsync_WithBlankVaultUsage_ReturnsValidationError(string usage)
    {
        var service = CreateService();
        var dto = new CreateVaultDto("my-vault", usage, "S-1-5-32-544", "S-1-5-32-545");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_WithVaultUsageExceeding256Chars_ReturnsValidationError()
    {
        var service = CreateService();
        var longUsage = new string('x', 257);
        var dto = new CreateVaultDto("my-vault", longUsage, "S-1-5-32-544", "S-1-5-32-545");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_WithVaultUsageExactly256Chars_Succeeds()
    {
        var service = CreateService();
        var maxUsage = new string('x', 256);
        var dto = new CreateVaultDto("my-vault", maxUsage, "S-1-5-32-544", "S-1-5-32-545");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task RunAsync_WithInvalidOwnerSid_ReturnsValidationError(string ownerSid)
    {
        var service = CreateService();
        var dto = new CreateVaultDto("my-vault", "usage", ownerSid, "S-1-5-32-545");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public async Task RunAsync_WithInvalidContributorSid_ReturnsValidationError(string contributorSid)
    {
        var service = CreateService();
        var dto = new CreateVaultDto("my-vault", "usage", "S-1-5-32-544", contributorSid);

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_OnSuccess_EmitsAuditEntryWithStatusCode201()
    {
        var auditSink = new FakeAuditSink();
        var service = new CreateVaultService(
            new FakeCertificateManager(),
            new FakeVaultRepository(),
            new FakeVaultKeyRepository(),
            new FakeTransactionCoordinator(),
            auditSink,
            new FakeRequestCorrelation());

        await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        Assert.Equal(201, auditSink.Entries[0].StatusCode);
        Assert.Equal("vault.create", auditSink.Entries[0].Operation);
        Assert.True(auditSink.Entries[0].Success);
    }

    [Fact]
    public async Task RunAsync_WhenAuditSinkThrows_StillReturnsSuccess()
    {
        var service = new CreateVaultService(
            new FakeCertificateManager(),
            new FakeVaultRepository(),
            new FakeVaultKeyRepository(),
            new FakeTransactionCoordinator(),
            new ThrowingAuditSink(),
            new FakeRequestCorrelation());

        var result = await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultAlreadyExists_ReturnsConflict()
    {
        var existing = new Vault.Data.Models.Vault(
            Guid.NewGuid(),
            "my-vault",
            "old usage",
            "S-1-5-32-544",
            "S-1-5-32-545",
            false,
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);

        var vaultRepo = new FakeVaultRepository([existing]);
        var service = CreateService(vaultRepo);
        var dto = ValidDto("my-vault");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Conflict, result);
        Assert.Single(vaultRepo.Vaults); // no new vault created
    }

    [Fact]
    public async Task RunAsync_WhenVaultAlreadyExists_WritesFailureAudit()
    {
        var existing = new Vault.Data.Models.Vault(
            Guid.NewGuid(),
            "my-vault",
            "old usage",
            "S-1-5-32-544",
            "S-1-5-32-545",
            false,
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);

        var auditSink = new FakeAuditSink();
        var service = new CreateVaultService(
            new FakeCertificateManager(),
            new FakeVaultRepository([existing]),
            new FakeVaultKeyRepository(),
            new FakeTransactionCoordinator(),
            auditSink,
            new FakeRequestCorrelation());

        await service.RunAsync(ValidDto("my-vault"), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.create", entry.Operation);
        Assert.False(entry.Success);
        Assert.Equal(409, entry.StatusCode);
        Assert.Equal("my-vault", entry.VaultName);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_CreatesVaultAndKey()
    {
        var vaultRepo = new FakeVaultRepository();
        var keyRepo = new FakeVaultKeyRepository();
        var service = CreateService(vaultRepo, keyRepo);
        var dto = ValidDto();

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Single(vaultRepo.Vaults);
        Assert.Single(keyRepo.Keys);

        var vault = vaultRepo.Vaults[0];
        Assert.Equal("my-vault", vault.VaultName);
        Assert.Equal("Test usage", vault.VaultUsage);
        Assert.Equal("S-1-5-32-544", vault.OwnerSid);
        Assert.Equal("S-1-5-32-545", vault.ContributorSid);
        Assert.False(vault.IsDeleted);

        var key = keyRepo.Keys[0];
        Assert.Equal(vault.VaultId, key.VaultId);
        Assert.True(key.IsActive);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_ForwardsCancellationTokenToCreateAsync()
    {
        var vaultRepo = new FakeVaultRepository();
        var service = CreateService(vaultRepo);
        var cts = new CancellationTokenSource();

        await service.RunAsync(ValidDto(), cts.Token);

        Assert.Equal(cts.Token, vaultRepo.LastCreateCancellationToken);
    }

    [Fact]
    public async Task RunAsync_WithValidDto_ForwardsCancellationTokenToKeyCreateAsync()
    {
        var keyRepo = new FakeVaultKeyRepository();
        var service = CreateService(keyRepo: keyRepo);
        var cts = new CancellationTokenSource();

        await service.RunAsync(ValidDto(), cts.Token);

        Assert.Equal(cts.Token, keyRepo.LastCreateCancellationToken);
    }

    [Fact]
    public async Task RunAsync_InstallsCertificateBeforeDatabaseCommit()
    {
        var events = new List<string>();

        var certManager = new FakeCertificateManager();
        certManager.OnInstall = () => events.Add("Install");

        var txCoordinator = new OrderRecordingTransactionCoordinator(events);

        var service = new CreateVaultService(
            certManager,
            new FakeVaultRepository(),
            new FakeVaultKeyRepository(),
            txCoordinator,
            new FakeAuditSink(),
            new FakeRequestCorrelation());

        var result = await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        var commitIndex = events.IndexOf("Commit");
        var installIndex = events.IndexOf("Install");
        Assert.True(commitIndex >= 0, "CommitAsync was never called.");
        Assert.True(installIndex >= 0, "InstallCertificate was never called.");
        Assert.True(installIndex < commitIndex, $"InstallCertificate (index {installIndex}) must occur before CommitAsync (index {commitIndex}).");
    }

    [Fact]
    public async Task RunAsync_WhenCommitFails_RemovesCertificateFromStore()
    {
        var certManager = new FakeCertificateManager();
        var removedThumbprints = new List<string>();
        certManager.OnRemove = thumbprint => removedThumbprints.Add(thumbprint);

        var txCoordinator = new ThrowingCommitTransactionCoordinator();

        var service = new CreateVaultService(
            certManager,
            new FakeVaultRepository(),
            new FakeVaultKeyRepository(),
            txCoordinator,
            new FakeAuditSink(),
            new FakeRequestCorrelation());

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.RunAsync(ValidDto(), CancellationToken.None));

        Assert.Single(removedThumbprints);
        Assert.Equal(1, certManager.InstallCallCount);
    }

    [Fact]
    public async Task RunAsync_WithExportPath_AndMatchingPasswords_ExportsPfx()
    {
        var certManager = new FakeCertificateManager();
        var auditSink = new FakeAuditSink();
        var service = CreateService(
            certManager: certManager,
            auditSink: auditSink,
            maskedLineReader: _ => "export-pass");
        var dto = new CreateVaultDto("my-vault", "Test usage", "S-1-5-32-544", "S-1-5-32-545", @"C:\temp\my-vault.pfx");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(1, certManager.ExportCallCount);
        Assert.Equal(@"C:\temp\my-vault.pfx", certManager.LastExportPath);
        Assert.Contains("PfxExportPerformed=True", auditSink.Entries[0].Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WithoutExportPath_DoesNotExportPfx()
    {
        var certManager = new FakeCertificateManager();
        var service = CreateService(certManager: certManager);

        var result = await service.RunAsync(ValidDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(0, certManager.ExportCallCount);
    }

    [Fact]
    public async Task RunAsync_WithExportPath_AndEmptyPassword_SkipsExportAndSucceeds()
    {
        var certManager = new FakeCertificateManager();
        var service = CreateService(
            certManager: certManager,
            maskedLineReader: _ => string.Empty);
        var dto = new CreateVaultDto("my-vault", "Test usage", "S-1-5-32-544", "S-1-5-32-545", @"C:\temp\my-vault.pfx");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(0, certManager.ExportCallCount);
    }

    [Fact]
    public async Task RunAsync_WithExportPath_AndPasswordMismatch_SkipsExportAndSucceeds()
    {
        var certManager = new FakeCertificateManager();
        var reads = 0;
        var service = CreateService(
            certManager: certManager,
            maskedLineReader: _ => reads++ == 0 ? "first" : "second");
        var dto = new CreateVaultDto("my-vault", "Test usage", "S-1-5-32-544", "S-1-5-32-545", @"C:\temp\my-vault.pfx");

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(0, certManager.ExportCallCount);
    }

    [Fact]
    public async Task RunAsync_WithExportPath_DoesNotLeakPasswordToAudit()
    {
        var certManager = new FakeCertificateManager();
        var auditSink = new FakeAuditSink();
        var service = CreateService(
            certManager: certManager,
            auditSink: auditSink,
            maskedLineReader: _ => "SuperSecret!42");
        var dto = new CreateVaultDto("my-vault", "Test usage", "S-1-5-32-544", "S-1-5-32-545", @"C:\temp\my-vault.pfx");

        await service.RunAsync(dto, CancellationToken.None);

        Assert.DoesNotContain("SuperSecret!42", auditSink.Entries[0].Details ?? string.Empty, StringComparison.Ordinal);
    }

    private static CreateVaultService CreateService(
        FakeVaultRepository? vaultRepo = null,
        FakeVaultKeyRepository? keyRepo = null,
        FakeCertificateManager? certManager = null,
        FakeAuditSink? auditSink = null,
        Func<string, string?>? maskedLineReader = null) =>
        new(
            certManager ?? new FakeCertificateManager(),
            vaultRepo ?? new FakeVaultRepository(),
            keyRepo ?? new FakeVaultKeyRepository(),
            new FakeTransactionCoordinator(),
            auditSink ?? new FakeAuditSink(),
            new FakeRequestCorrelation(),
            cryptoOptions: null,
            maskedLineReader: maskedLineReader);

    private static CreateVaultDto ValidDto(string vaultName = "my-vault") =>
        new(vaultName, "Test usage", "S-1-5-32-544", "S-1-5-32-545");

    private sealed class OrderRecordingTransactionCoordinator(List<string> events) : ITransactionCoordinator
    {
        public Task<ITransactionHandle> BeginAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<ITransactionHandle>(new Handle(events));

        private sealed class Handle(List<string> events) : ITransactionHandle
        {
            public Task CommitAsync(CancellationToken cancellationToken = default)
            {
                events.Add("Commit");
                return Task.CompletedTask;
            }

            public Task RollbackAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class ThrowingCommitTransactionCoordinator : ITransactionCoordinator
    {
        public Task<ITransactionHandle> BeginAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<ITransactionHandle>(new Handle());

        private sealed class Handle : ITransactionHandle
        {
            public Task CommitAsync(CancellationToken cancellationToken = default)
                => throw new InvalidOperationException("Simulated commit failure.");

            public Task RollbackAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
