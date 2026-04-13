// <copyright file="RotateVaultServiceTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;
using Vault.Core.Contracts.Cqrs;
using Vault.Data.Models;

namespace Vault.Command.Test.Services;

public class RotateVaultServiceTests
{
    private const string VaultName = "test-vault";
    private const string OwnerSid = "S-1-5-32-544";

    // ─────────────────────────────────────────────────────────────────────────────
    // Input validation
    // ─────────────────────────────────────────────────────────────────────────────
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

        var result = await service.RunAsync(new RotateVaultDto(name), CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Vault lookup
    // ─────────────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task RunAsync_WhenVaultNotFound_ReturnsNotFound()
    {
        var service = CreateService(lineReader: _ => VaultName);

        var result = await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.NotFound, result);
    }

    [Fact]
    public async Task RunAsync_WhenVaultIsSoftDeleted_ReturnsNotFound()
    {
        var vault = ActiveVault() with { IsDeleted = true };
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            lineReader: _ => VaultName);

        var result = await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.NotFound, result);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Authorization
    // ─────────────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_ReturnsAuthorizationError()
    {
        var vault = ActiveVault();
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            checker: new FakeOwnerGroupChecker(isMember: false),
            lineReader: _ => VaultName);

        var result = await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.AuthorizationError, result);
    }

    [Fact]
    public async Task RunAsync_WhenNotOwnerGroupMember_ChecksVaultOwnerSid()
    {
        var vault = ActiveVault();
        var checker = new FakeOwnerGroupChecker(isMember: false);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            checker: checker,
            lineReader: _ => VaultName);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(OwnerSid, checker.LastCheckedSid);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Typed-vault-name confirmation
    // ─────────────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task RunAsync_WhenConfirmationMismatch_ReturnsCancelled()
    {
        var vault = ActiveVault();
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            lineReader: _ => "wrong-name");

        var result = await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Cancelled, result);
    }

    [Fact]
    public async Task RunAsync_WhenConfirmationIsNull_ReturnsCancelled()
    {
        var vault = ActiveVault();
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            lineReader: _ => null);

        var result = await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Cancelled, result);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Zero-secrets success path
    // ─────────────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task RunAsync_WithZeroActiveSecrets_ReturnsSuccess()
    {
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets();

        var result = await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WithZeroActiveSecrets_CommitsTransaction()
    {
        var tx = new FakeTransactionCoordinator();
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(tx: tx);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(1, tx.Begins);
        Assert.Equal(1, tx.Commits);
        Assert.Equal(0, tx.Rollbacks);
    }

    [Fact]
    public async Task RunAsync_WithZeroActiveSecrets_ActivatesNewKey()
    {
        var (service, keyRepo, _, _) = CreateFullServiceWithZeroSecrets();

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.NotEqual(Guid.Empty, keyRepo.LastActivateVaultKeyId);
    }

    [Fact]
    public async Task RunAsync_WithZeroActiveSecrets_DeactivatesOldKey()
    {
        var (service, keyRepo, _, _) = CreateFullServiceWithZeroSecrets();
        var oldKeyId = keyRepo.Keys[0].VaultKeyId;

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(oldKeyId, keyRepo.LastDeactivateVaultKeyId);
    }

    [Fact]
    public async Task RunAsync_WithZeroActiveSecrets_InstallsNewCertificate()
    {
        var certManager = new FakeCertificateManager();
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(certManager: certManager);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(1, certManager.InstallCallCount);
    }

    [Fact]
    public async Task RunAsync_WithZeroActiveSecrets_RemovesOldCertificate()
    {
        var removedThumbprints = new List<string>();
        var certManager = new FakeCertificateManager();
        certManager.OnRemove = t => removedThumbprints.Add(t);
        var (service, keyRepo, _, _) = CreateFullServiceWithZeroSecrets(certManager: certManager);
        var oldThumbprint = keyRepo.Keys[0].Thumbprint;

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Single(removedThumbprints);
        Assert.Equal(oldThumbprint, removedThumbprints[0]);
    }

    [Fact]
    public async Task RunAsync_WithZeroActiveSecrets_DoesNotCallDecryptOrEncrypt()
    {
        var crypto = new FakeSecretCryptoService();
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(cryptoService: crypto);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(0, crypto.DecryptCallCount);
        Assert.Equal(0, crypto.EncryptCallCount);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // N-secrets success path
    // ─────────────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task RunAsync_WithThreeActiveSecrets_DecryptsAndReencryptsAll()
    {
        var crypto = new FakeSecretCryptoService();
        var (service, _, secretRepo, vault) = CreateFullServiceWithNSecrets(secretCount: 3, cryptoService: crypto);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(3, crypto.DecryptCallCount);
        Assert.Equal(3, crypto.EncryptCallCount);
    }

    [Fact]
    public async Task RunAsync_WithThreeActiveSecrets_CallsUpdateForEachSecret()
    {
        var secretRepo = new FakeSecretRepository();
        var vault = ActiveVault();
        secretRepo.ActiveReadContextsReturnValue = BuildContextList(vault.VaultId, 3);
        var keyRepo = new FakeVaultKeyRepository([ActiveKey(vault.VaultId)]);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            keyRepo: keyRepo,
            secretRepo: secretRepo,
            cryptoService: new FakeSecretCryptoService(),
            lineReader: _ => VaultName);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(3, secretRepo.UpdateIfVersionMatchesCallCount);
    }

    [Fact]
    public async Task RunAsync_WithThreeActiveSecrets_CommitsTransactionOnce()
    {
        var tx = new FakeTransactionCoordinator();
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository();
        secretRepo.ActiveReadContextsReturnValue = BuildContextList(vault.VaultId, 3);
        var keyRepo = new FakeVaultKeyRepository([ActiveKey(vault.VaultId)]);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            keyRepo: keyRepo,
            secretRepo: secretRepo,
            cryptoService: new FakeSecretCryptoService(),
            tx: tx,
            lineReader: _ => VaultName);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(1, tx.Begins);
        Assert.Equal(1, tx.Commits);
        Assert.Equal(0, tx.Rollbacks);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Optimistic-concurrency conflict
    // ─────────────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task RunAsync_WhenVersionMismatch_ReturnsConflict()
    {
        var secretRepo = new FakeSecretRepository { UpdateIfVersionMatchesShouldReturnNull = true };
        var vault = ActiveVault();
        secretRepo.ActiveReadContextsReturnValue = BuildContextList(vault.VaultId, 1);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            keyRepo: new FakeVaultKeyRepository([ActiveKey(vault.VaultId)]),
            secretRepo: secretRepo,
            cryptoService: new FakeSecretCryptoService(),
            lineReader: _ => VaultName);

        var result = await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Conflict, result);
    }

    [Fact]
    public async Task RunAsync_WhenVersionMismatch_RollsBackTransaction()
    {
        var tx = new FakeTransactionCoordinator();
        var secretRepo = new FakeSecretRepository { UpdateIfVersionMatchesShouldReturnNull = true };
        var vault = ActiveVault();
        secretRepo.ActiveReadContextsReturnValue = BuildContextList(vault.VaultId, 1);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            keyRepo: new FakeVaultKeyRepository([ActiveKey(vault.VaultId)]),
            secretRepo: secretRepo,
            cryptoService: new FakeSecretCryptoService(),
            tx: tx,
            lineReader: _ => VaultName);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(1, tx.Rollbacks);
        Assert.Equal(0, tx.Commits);
    }

    [Fact]
    public async Task RunAsync_WhenVersionMismatch_DoesNotActivateNewKey()
    {
        var secretRepo = new FakeSecretRepository { UpdateIfVersionMatchesShouldReturnNull = true };
        var vault = ActiveVault();
        secretRepo.ActiveReadContextsReturnValue = BuildContextList(vault.VaultId, 1);
        var keyRepo = new FakeVaultKeyRepository([ActiveKey(vault.VaultId)]);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            keyRepo: keyRepo,
            secretRepo: secretRepo,
            cryptoService: new FakeSecretCryptoService(),
            lineReader: _ => VaultName);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(Guid.Empty, keyRepo.LastActivateVaultKeyId);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // DecryptAsync throws mid-loop (pre-transaction)
    // ─────────────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task RunAsync_WhenDecryptFails_ReturnsUnexpectedError()
    {
        var crypto = new FakeSecretCryptoService { DecryptShouldThrow = true };
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository();
        secretRepo.ActiveReadContextsReturnValue = BuildContextList(vault.VaultId, 1);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            keyRepo: new FakeVaultKeyRepository([ActiveKey(vault.VaultId)]),
            secretRepo: secretRepo,
            cryptoService: crypto,
            lineReader: _ => VaultName);

        var result = await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.UnexpectedError, result);
    }

    [Fact]
    public async Task RunAsync_WhenDecryptFails_TransactionIsNeverOpened()
    {
        var tx = new FakeTransactionCoordinator();
        var crypto = new FakeSecretCryptoService { DecryptShouldThrow = true };
        var vault = ActiveVault();
        var secretRepo = new FakeSecretRepository();
        secretRepo.ActiveReadContextsReturnValue = BuildContextList(vault.VaultId, 1);
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            keyRepo: new FakeVaultKeyRepository([ActiveKey(vault.VaultId)]),
            secretRepo: secretRepo,
            cryptoService: crypto,
            tx: tx,
            lineReader: _ => VaultName);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal(0, tx.Begins);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Post-commit old certificate removal failure
    // ─────────────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task RunAsync_WhenOldCertRemovalFails_ReturnsUnexpectedError()
    {
        var certManager = new FakeCertificateManager();
        certManager.OnRemove = _ => throw new InvalidOperationException("cert store unavailable");
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(certManager: certManager);

        var result = await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.UnexpectedError, result);
    }

    [Fact]
    public async Task RunAsync_WhenOldCertRemovalFails_AuditReflectsRotationCommitted()
    {
        var certManager = new FakeCertificateManager();
        certManager.OnRemove = _ => throw new InvalidOperationException("cert store unavailable");
        var auditSink = new FakeAuditSink();
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(certManager: certManager, auditSink: auditSink);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        var entry = Assert.Single(auditSink.Entries);
        Assert.Contains("RotationCommitted=True", entry.Details, StringComparison.Ordinal);
        Assert.Contains("OldCertificateRemoved=False", entry.Details, StringComparison.Ordinal);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // PFX export
    // ─────────────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task RunAsync_WithoutExportPath_DoesNotCallExport()
    {
        var certManager = new FakeCertificateManager();
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(certManager: certManager);

        await service.RunAsync(new RotateVaultDto(VaultName, ExportPath: null), CancellationToken.None);

        Assert.Equal(0, certManager.ExportCallCount);
    }

    [Fact]
    public async Task RunAsync_WithExportPath_AndMatchingPasswords_CallsExport()
    {
        var certManager = new FakeCertificateManager();
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(
            certManager: certManager,
            maskedLineReader: _ => "secret-pw");

        var result = await service.RunAsync(new RotateVaultDto(VaultName, ExportPath: @"C:\temp\vault.pfx"), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(1, certManager.ExportCallCount);
        Assert.Equal(@"C:\temp\vault.pfx", certManager.LastExportPath);
    }

    [Fact]
    public async Task RunAsync_WithExportPath_AndEmptyPassword_SkipsExport()
    {
        var certManager = new FakeCertificateManager();
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(
            certManager: certManager,
            maskedLineReader: _ => string.Empty);

        var result = await service.RunAsync(new RotateVaultDto(VaultName, ExportPath: @"C:\temp\vault.pfx"), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(0, certManager.ExportCallCount);
    }

    [Fact]
    public async Task RunAsync_WithExportPath_AndPasswordMismatch_SkipsExport()
    {
        var certManager = new FakeCertificateManager();
        var callCount = 0;
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(
            certManager: certManager,
            maskedLineReader: _ => callCount++ == 0 ? "first-pw" : "different-pw");

        var result = await service.RunAsync(new RotateVaultDto(VaultName, ExportPath: @"C:\temp\vault.pfx"), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(0, certManager.ExportCallCount);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Audit
    // ─────────────────────────────────────────────────────────────────────────────
    [Fact]
    public async Task RunAsync_WhenSuccess_WritesAuditWithCorrectOperation()
    {
        var auditSink = new FakeAuditSink();
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(auditSink: auditSink);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        Assert.Equal("vault.rotate", auditSink.Entries[0].Operation);
        Assert.True(auditSink.Entries[0].Success);
    }

    [Fact]
    public async Task RunAsync_WhenSuccess_AuditDetailsContainKeyFields()
    {
        var auditSink = new FakeAuditSink();
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(auditSink: auditSink);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        var details = auditSink.Entries[0].Details;
        Assert.Contains("RotationCommitted=True", details, StringComparison.Ordinal);
        Assert.Contains("OldCertificateRemoved=True", details, StringComparison.Ordinal);
        Assert.Contains("ExportRequested=False", details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WhenVaultNotFound_WritesFailureAudit()
    {
        var auditSink = new FakeAuditSink();
        var service = CreateService(auditSink: auditSink, lineReader: _ => VaultName);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        Assert.Equal("vault.rotate", auditSink.Entries[0].Operation);
        Assert.False(auditSink.Entries[0].Success);
        Assert.Equal(404, auditSink.Entries[0].StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenAccessDenied_WritesFailureAudit()
    {
        var vault = ActiveVault();
        var auditSink = new FakeAuditSink();
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            checker: new FakeOwnerGroupChecker(isMember: false),
            auditSink: auditSink,
            lineReader: _ => VaultName);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        Assert.False(auditSink.Entries[0].Success);
        Assert.Equal(403, auditSink.Entries[0].StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenCancelled_WritesFailureAudit()
    {
        var vault = ActiveVault();
        var auditSink = new FakeAuditSink();
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            auditSink: auditSink,
            lineReader: _ => "wrong-name");

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        Assert.False(auditSink.Entries[0].Success);
        Assert.Contains("Cancelled", auditSink.Entries[0].Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WhenConflict_WritesConflictAudit()
    {
        var secretRepo = new FakeSecretRepository { UpdateIfVersionMatchesShouldReturnNull = true };
        var vault = ActiveVault();
        secretRepo.ActiveReadContextsReturnValue = BuildContextList(vault.VaultId, 1);
        var auditSink = new FakeAuditSink();
        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            keyRepo: new FakeVaultKeyRepository([ActiveKey(vault.VaultId)]),
            secretRepo: secretRepo,
            cryptoService: new FakeSecretCryptoService(),
            auditSink: auditSink,
            lineReader: _ => VaultName);

        await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        Assert.False(auditSink.Entries[0].Success);
        Assert.Contains("Conflict", auditSink.Entries[0].Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WhenAuditSinkThrows_StillReturnsSuccess()
    {
        var (service, _, _, _) = CreateFullServiceWithZeroSecrets(auditSink: new ThrowingAuditSink());

        var result = await service.RunAsync(new RotateVaultDto(VaultName), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────────────
    private static Vault.Data.Models.Vault ActiveVault() =>
        new(
            Guid.NewGuid(),
            VaultName,
            "vault usage",
            OwnerSid,
            "S-1-5-32-545",
            false,
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);

    private static VaultKey ActiveKey(Guid vaultId) =>
        new(
            Guid.NewGuid(),
            vaultId,
            "AABB9900AABB9900AABB9900AABB9900AABB9900",
            Guid.NewGuid(),
            1,
            true,
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);

    private static IReadOnlyList<SecretReadContext> BuildContextList(Guid vaultId, int count)
    {
        var list = new List<SecretReadContext>(count);
        for (var i = 0; i < count; i++)
        {
            list.Add(new SecretReadContext(
                VaultId: vaultId,
                VaultName: VaultName,
                OwnerSid: OwnerSid,
                ContributorSid: "S-1-5-32-545",
                Thumbprint: "AABB9900AABB9900AABB9900AABB9900AABB9900",
                BindingId: Guid.NewGuid(),
                SecretId: Guid.NewGuid(),
                SecretName: $"secret-{i}",
                ReaderSid: "S-1-5-32-546",
                Ciphertext: [0x01, 0x02],
                Nonce: [0x03, 0x04],
                EncryptedDek: [0x05, 0x06],
                Version: [0x07, 0x08],
                CreatedAt: DateTime.UtcNow,
                ModifiedAt: DateTime.UtcNow));
        }

        return list;
    }

    /// <summary>Creates a complete service and its fakes for the zero-secrets success path.</summary>
    private static (RotateVaultService Service,
        FakeVaultKeyRepository KeyRepo,
        FakeSecretRepository SecretRepo,
        Vault.Data.Models.Vault Vault)
        CreateFullServiceWithZeroSecrets(
            FakeCertificateManager? certManager = null,
            FakeSecretCryptoService? cryptoService = null,
            FakeTransactionCoordinator? tx = null,
            IAuditSink? auditSink = null,
            Func<string, string?>? maskedLineReader = null)
    {
        var vault = ActiveVault();
        var keyRepo = new FakeVaultKeyRepository([ActiveKey(vault.VaultId)]);
        var secretRepo = new FakeSecretRepository();

        var service = CreateService(
            certManager: certManager,
            cryptoService: cryptoService,
            vaultRepo: new FakeVaultRepository([vault]),
            keyRepo: keyRepo,
            secretRepo: secretRepo,
            tx: tx,
            auditSink: auditSink,
            lineReader: _ => VaultName,
            maskedLineReader: maskedLineReader);

        return (service, keyRepo, secretRepo, vault);
    }

    private static (RotateVaultService Service,
        FakeVaultKeyRepository KeyRepo,
        FakeSecretRepository SecretRepo,
        Vault.Data.Models.Vault Vault)
        CreateFullServiceWithNSecrets(
            int secretCount,
            FakeSecretCryptoService? cryptoService = null)
    {
        var vault = ActiveVault();
        var keyRepo = new FakeVaultKeyRepository([ActiveKey(vault.VaultId)]);
        var secretRepo = new FakeSecretRepository();
        secretRepo.ActiveReadContextsReturnValue = BuildContextList(vault.VaultId, secretCount);

        var service = CreateService(
            vaultRepo: new FakeVaultRepository([vault]),
            keyRepo: keyRepo,
            secretRepo: secretRepo,
            cryptoService: cryptoService ?? new FakeSecretCryptoService(),
            lineReader: _ => VaultName);

        return (service, keyRepo, secretRepo, vault);
    }

    private static RotateVaultService CreateService(
        FakeCertificateManager? certManager = null,
        FakeSecretCryptoService? cryptoService = null,
        FakeVaultRepository? vaultRepo = null,
        FakeVaultKeyRepository? keyRepo = null,
        FakeSecretRepository? secretRepo = null,
        FakeOwnerGroupChecker? checker = null,
        FakeTransactionCoordinator? tx = null,
        IAuditSink? auditSink = null,
        Func<string, string?>? lineReader = null,
        Func<string, string?>? maskedLineReader = null) =>
        new(
            certManager ?? new FakeCertificateManager(),
            cryptoService ?? new FakeSecretCryptoService(),
            vaultRepo ?? new FakeVaultRepository(),
            keyRepo ?? new FakeVaultKeyRepository(),
            secretRepo ?? new FakeSecretRepository(),
            checker ?? new FakeOwnerGroupChecker(),
            tx ?? new FakeTransactionCoordinator(),
            auditSink ?? new FakeAuditSink(),
            new FakeRequestCorrelation(),
            cryptoOptions: null,
            lineReader: lineReader,
            maskedLineReader: maskedLineReader);
}
