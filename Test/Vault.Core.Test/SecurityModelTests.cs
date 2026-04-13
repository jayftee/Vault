// <copyright file="SecurityModelTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text;

using Vault.Core.Contracts;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Core.Services;
using Vault.Core.Services.Cqrs;
using Vault.Common.Security;
using Vault.Data.Interfaces;
using Vault.Data.Models;

namespace Vault.Core.Test;

using CqrsCreateSecretCommand = Vault.Core.Models.Cqrs.CreateSecretCommand;
using CqrsUpdateSecretCommand = Vault.Core.Models.Cqrs.UpdateSecretCommand;
using CqrsSoftDeleteSecretCommand = Vault.Core.Models.Cqrs.SoftDeleteSecretCommand;
using CqrsRestoreSecretCommand = Vault.Core.Models.Cqrs.RestoreSecretCommand;

/// <summary>
/// End-to-end security model tests that exercise every secret operation against
/// the real <see cref="AuthorizationService"/> and handler stack, using a
/// lightweight in-memory repository.
///
/// The SIDs are intentionally aligned with the <c>WindowsTestAuthHandler</c>
/// defaults in Vault.RestApi.Test so that a scenario can be traced from HTTP
/// all the way through the business and authorization layers without ambiguity.
///
/// Callers
/// ───────
/// Alice — vault contributor (CallerSid: S-1-5-21-0-0-0-1001, groups: [VaultContributorGroupSid])
/// Matches the default <c>WindowsTestAuthHandler</c> user identity.
/// As a contributor she can read, create, update, delete, and restore any secret.
///
/// Bob — direct reader only (CallerSid: S-1-5-21-0-0-0-1002, no group memberships)
/// Can only read secrets where his individual SID appears as the readerSid.
/// All management operations (create / update / delete / restore) are denied.
///
/// Charlie — unauthorized stranger (CallerSid: S-1-5-21-0-0-0-9999, no group memberships)
/// Has no matching SIDs in any vault ACL; every request is denied.
///
/// Dave — owner AND contributor (CallerSid: S-1-5-21-0-0-0-2001, groups: [VaultOwnerGroupSid, VaultContributorGroupSid])
/// Demonstrates that multi-group membership works: the contributor role grants full
/// REST API access even though the user is also in the owner group.
///
/// Vault ACL
/// ─────────
/// ownerGroupSid = S-1-5-21-0-0-0-100 (owner-only members are DENIED REST API access — per the intentional owner-inversion design)
/// contributorGroupSid = S-1-5-21-0-0-0-500 (members can manage all secrets in the vault)
/// </summary>
public class SecurityModelTests
{
    // ─── SIDs ─────────────────────────────────────────────────────────────────

    /// <summary>Matches DefaultUser.Sid in SecretsApiFactory (WindowsTestAuthHandler default).</summary>
    private const string AliceSid = "S-1-5-21-0-0-0-1001";

    private const string BobSid = "S-1-5-21-0-0-0-1002";
    private const string CharlieSid = "S-1-5-21-0-0-0-9999";
    private const string DaveSid = "S-1-5-21-0-0-0-2001";
    private const string VaultOwnerGroupSid = "S-1-5-21-0-0-0-100";
    private const string VaultContributorGroupSid = "S-1-5-21-0-0-0-500";

    // Version [1,2,3] → Base64 "AQID" → ETag "W/\"AQID\"" (per ConcurrencyService).
    private const string ValidEtag = "W/\"AQID\"";

    private static readonly Guid VaultId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
    private static readonly Guid BindingId = Guid.Parse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
    private static readonly Guid SecretId = Guid.Parse("cccccccc-cccc-cccc-cccc-cccccccccccc");
    private const string VaultName = "security-test-vault";
    private static readonly DateTime FixedDate = new(2026, 03, 07, 12, 0, 0, DateTimeKind.Utc);

    // ─── Caller contexts ──────────────────────────────────────────────────────

    private static RequestContext AliceContext => new(
        CallerIdentity: "CORP\\alice",
        CallerSid: AliceSid,
        CallerGroupSids: [VaultContributorGroupSid],
        CorrelationId: "sec-test",
        RemoteIp: "127.0.0.1",
        ApiVersion: "v1");

    private static RequestContext BobContext => new(
        CallerIdentity: "CORP\\bob",
        CallerSid: BobSid,
        CallerGroupSids: [],
        CorrelationId: "sec-test",
        RemoteIp: "127.0.0.1",
        ApiVersion: "v1");

    private static RequestContext CharlieContext => new(
        CallerIdentity: "CORP\\charlie",
        CallerSid: CharlieSid,
        CallerGroupSids: [],
        CorrelationId: "sec-test",
        RemoteIp: "127.0.0.1",
        ApiVersion: "v1");

    private static RequestContext DaveContext => new(
        CallerIdentity: "CORP\\dave",
        CallerSid: DaveSid,
        CallerGroupSids: [VaultOwnerGroupSid, VaultContributorGroupSid],
        CorrelationId: "sec-test",
        RemoteIp: "127.0.0.1",
        ApiVersion: "v1");

    // ─── GetSecret ────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetSecret_AliceIsContributor_CanReadSecretWhoseReaderSidIsBobs()
    {
        // Secret's readerSid is Bob — Alice is a contributor so she can read any secret.
        var handler = CreateReadHandler(CreateReadCtx("bob-secret", readerSid: BobSid));

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "bob-secret", AliceContext));

        Assert.True(result.IsSuccess);
        Assert.Equal("bob-secret", result.Value!.Name);
    }

    [Fact]
    public async Task GetSecret_BobIsDirectReader_CanReadSecretWithHisOwnSid()
    {
        // Secret's readerSid is Bob's personal SID — direct reader match.
        var handler = CreateReadHandler(CreateReadCtx("bob-secret", readerSid: BobSid));

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "bob-secret", BobContext));

        Assert.True(result.IsSuccess);
        Assert.Equal("bob-secret", result.Value!.Name);
    }

    [Fact]
    public async Task GetSecret_BobCannotRead_SecretWhoseReaderSidIsAlices()
    {
        // Secret's readerSid is Alice's personal SID — Bob has no matching SID.
        var handler = CreateReadHandler(CreateReadCtx("alice-secret", readerSid: AliceSid));

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "alice-secret", BobContext));

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
    }

    [Fact]
    public async Task GetSecret_CharlieHasNoMatchingSid_ReturnsForbidden()
    {
        // Charlie has no group memberships and his SID does not match the readerSid.
        var handler = CreateReadHandler(CreateReadCtx("alice-secret", readerSid: AliceSid));

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "alice-secret", CharlieContext));

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
    }

    [Fact]
    public async Task GetSecret_DaveIsOwnerAndContributor_CanReadSecret()
    {
        var handler = CreateReadHandler(CreateReadCtx("bob-secret", readerSid: BobSid));

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "bob-secret", DaveContext));

        Assert.True(result.IsSuccess);
        Assert.Equal("bob-secret", result.Value!.Name);
    }

    // ─── ListSecrets ──────────────────────────────────────────────────────────

    [Fact]
    public async Task ListSecrets_AliceIsContributor_SeesAllSecretsInVault()
    {
        IReadOnlyList<SecretListProjection> projections =
        [
            CreateListProjection("alice-secret", readerSid: AliceSid),
            CreateListProjection("bob-secret", readerSid: BobSid),
        ];

        var handler = CreateListHandler(projections);

        var result = await handler.HandleAsync(new ListSecretsQuery(VaultName, 50, 0, null, false, AliceContext));

        Assert.True(result.IsSuccess);
        Assert.Equal(2, result.Value!.Total);
        Assert.Equal(2, result.Value.Items.Count);
    }

    [Fact]
    public async Task ListSecrets_BobHasNoContributorRole_SeesOnlyHisOwnSecret()
    {
        IReadOnlyList<SecretListProjection> projections =
        [
            CreateListProjection("alice-secret", readerSid: AliceSid),
            CreateListProjection("bob-secret", readerSid: BobSid),
        ];

        var handler = CreateListHandler(projections);

        var result = await handler.HandleAsync(new ListSecretsQuery(VaultName, 50, 0, null, false, BobContext));

        Assert.True(result.IsSuccess);
        Assert.Equal(1, result.Value!.Total);
        Assert.Equal("bob-secret", result.Value.Items[0].Name);
    }

    [Fact]
    public async Task ListSecrets_CharlieHasNoMatchingSid_ReturnsForbidden()
    {
        IReadOnlyList<SecretListProjection> projections =
        [
            CreateListProjection("alice-secret", readerSid: AliceSid),
            CreateListProjection("bob-secret", readerSid: BobSid),
        ];

        var handler = CreateListHandler(projections);

        var result = await handler.HandleAsync(new ListSecretsQuery(VaultName, 50, 0, null, false, CharlieContext));

        Assert.False(result.IsSuccess);
        Assert.Equal(403, result.StatusCode);
        Assert.Equal("authorization.forbidden", result.ErrorInfo!.Code);
    }

    [Fact]
    public async Task ListSecrets_DaveIsOwnerAndContributor_SeesAllSecrets()
    {
        IReadOnlyList<SecretListProjection> projections =
        [
            CreateListProjection("alice-secret", readerSid: AliceSid),
            CreateListProjection("bob-secret", readerSid: BobSid),
        ];

        var handler = CreateListHandler(projections);

        var result = await handler.HandleAsync(new ListSecretsQuery(VaultName, 50, 0, null, false, DaveContext));

        Assert.True(result.IsSuccess);
        Assert.Equal(2, result.Value!.Total);
        Assert.Equal(2, result.Value.Items.Count);
    }

    // ─── CreateSecret ─────────────────────────────────────────────────────────

    [Fact]
    public async Task CreateSecret_AliceIsContributor_CanCreate()
    {
        var handler = CreateCreateHandler(writeCtx: CreateWriteCtx(secretId: null));
        var command = new CqrsCreateSecretCommand(VaultName, "new-secret", "value", null, AliceContext);

        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal("new-secret", result.Value!.Name);
    }

    [Fact]
    public async Task CreateSecret_BobIsNotContributor_ReturnsForbidden()
    {
        var handler = CreateCreateHandler(writeCtx: CreateWriteCtx(secretId: null));
        var command = new CqrsCreateSecretCommand(VaultName, "new-secret", "value", null, BobContext);

        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
    }

    [Fact]
    public async Task CreateSecret_CharlieIsNotContributor_ReturnsForbidden()
    {
        var handler = CreateCreateHandler(writeCtx: CreateWriteCtx(secretId: null));
        var command = new CqrsCreateSecretCommand(VaultName, "new-secret", "value", null, CharlieContext);

        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
    }

    [Fact]
    public async Task CreateSecret_DaveIsOwnerAndContributor_CanCreate()
    {
        var handler = CreateCreateHandler(writeCtx: CreateWriteCtx(secretId: null));
        var command = new CqrsCreateSecretCommand(VaultName, "new-secret", "value", null, DaveContext);

        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal("new-secret", result.Value!.Name);
    }

    // ─── UpdateSecret ─────────────────────────────────────────────────────────

    [Fact]
    public async Task UpdateSecret_AliceIsContributor_CanUpdate()
    {
        var handler = CreateUpdateHandler(writeCtx: CreateWriteCtx(secretId: SecretId));
        var command = new CqrsUpdateSecretCommand(VaultName, "existing-secret", "new-value", null, ValidEtag, AliceContext);

        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
    }

    [Fact]
    public async Task UpdateSecret_BobIsReaderOnly_ReturnsForbidden()
    {
        // Bob can read the secret (his SID is the readerSid) but CanManageSecret requires
        // contributor membership — read access alone is insufficient for writes.
        var handler = CreateUpdateHandler(writeCtx: CreateWriteCtx(secretId: SecretId));
        var command = new CqrsUpdateSecretCommand(VaultName, "existing-secret", "new-value", null, ValidEtag, BobContext);

        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
    }

    [Fact]
    public async Task UpdateSecret_CharlieHasNoAccess_ReturnsForbidden()
    {
        var handler = CreateUpdateHandler(writeCtx: CreateWriteCtx(secretId: SecretId));
        var command = new CqrsUpdateSecretCommand(VaultName, "existing-secret", "new-value", null, ValidEtag, CharlieContext);

        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
    }

    [Fact]
    public async Task UpdateSecret_DaveIsOwnerAndContributor_CanUpdate()
    {
        var handler = CreateUpdateHandler(writeCtx: CreateWriteCtx(secretId: SecretId));
        var command = new CqrsUpdateSecretCommand(VaultName, "existing-secret", "new-value", null, ValidEtag, DaveContext);

        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
    }

    // ─── DeleteSecret ─────────────────────────────────────────────────────────

    [Fact]
    public async Task DeleteSecret_AliceIsContributor_CanDelete()
    {
        var handler = CreateDeleteHandler(mutateCtx: CreateMutateCtx(isDeleted: false));
        var command = new CqrsSoftDeleteSecretCommand(VaultName, "existing-secret", ValidEtag, AliceContext);

        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.True(result.Value);
    }

    [Fact]
    public async Task DeleteSecret_BobIsReaderOnly_ReturnsForbidden()
    {
        var handler = CreateDeleteHandler(mutateCtx: CreateMutateCtx(isDeleted: false));
        var command = new CqrsSoftDeleteSecretCommand(VaultName, "existing-secret", ValidEtag, BobContext);

        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
    }

    [Fact]
    public async Task DeleteSecret_CharlieHasNoAccess_ReturnsForbidden()
    {
        var handler = CreateDeleteHandler(mutateCtx: CreateMutateCtx(isDeleted: false));
        var command = new CqrsSoftDeleteSecretCommand(VaultName, "existing-secret", ValidEtag, CharlieContext);

        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
    }

    [Fact]
    public async Task DeleteSecret_DaveIsOwnerAndContributor_CanDelete()
    {
        var handler = CreateDeleteHandler(mutateCtx: CreateMutateCtx(isDeleted: false));
        var command = new CqrsSoftDeleteSecretCommand(VaultName, "existing-secret", ValidEtag, DaveContext);

        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.True(result.Value);
    }

    // ─── RestoreSecret ────────────────────────────────────────────────────────

    [Fact]
    public async Task RestoreSecret_AliceIsContributor_CanRestore()
    {
        var handler = CreateRestoreHandler(mutateCtx: CreateMutateCtx(isDeleted: true));
        var command = new CqrsRestoreSecretCommand(VaultName, "deleted-secret", AliceContext);

        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal("deleted-secret", result.Value!.Name);
    }

    [Fact]
    public async Task RestoreSecret_BobIsReaderOnly_ReturnsForbidden()
    {
        var handler = CreateRestoreHandler(mutateCtx: CreateMutateCtx(isDeleted: true));
        var command = new CqrsRestoreSecretCommand(VaultName, "deleted-secret", BobContext);

        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
    }

    [Fact]
    public async Task RestoreSecret_CharlieHasNoAccess_ReturnsForbidden()
    {
        var handler = CreateRestoreHandler(mutateCtx: CreateMutateCtx(isDeleted: true));
        var command = new CqrsRestoreSecretCommand(VaultName, "deleted-secret", CharlieContext);

        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
    }

    [Fact]
    public async Task RestoreSecret_DaveIsOwnerAndContributor_CanRestore()
    {
        var handler = CreateRestoreHandler(mutateCtx: CreateMutateCtx(isDeleted: true));
        var command = new CqrsRestoreSecretCommand(VaultName, "deleted-secret", DaveContext);

        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal("deleted-secret", result.Value!.Name);
    }

    // ─── Handler factories ────────────────────────────────────────────────────

    private static AuthorizationService CreateAuthService()
        => new(new IdentityContextService(new ActiveDirectoryService()));

    private static ReadSecretQueryHandler CreateReadHandler(SecretReadContext ctx)
        => new(
            new InMemoryRepository(readCtx: ctx),
            CreateAuthService(),
            new FakeSecretCryptoService(),
            new ConcurrencyService());

    private static ListSecretsQueryHandler CreateListHandler(IReadOnlyList<SecretListProjection> projections)
        => new(
            new InMemoryRepository(listProjections: projections),
            CreateAuthService());

    private static CreateSecretCommandHandler CreateCreateHandler(SecretWriteContext? writeCtx)
        => new(
            new InMemoryRepository(writeCtx: writeCtx),
            CreateAuthService(),
            new PassthroughReaderGroupResolver(),
            new FakeSecretCryptoService(),
            new ConcurrencyService(),
            new FixedClock());

    private static UpdateSecretCommandHandler CreateUpdateHandler(SecretWriteContext? writeCtx)
        => new(
            new InMemoryRepository(writeCtx: writeCtx),
            CreateAuthService(),
            new PassthroughReaderGroupResolver(),
            new FakeSecretCryptoService(),
            new ConcurrencyService(),
            new FixedClock());

    private static SoftDeleteSecretCommandHandler CreateDeleteHandler(SecretMutateContext? mutateCtx)
        => new(
            new InMemoryRepository(mutateCtx: mutateCtx),
            CreateAuthService(),
            new ConcurrencyService(),
            new FixedClock());

    private static RestoreSecretCommandHandler CreateRestoreHandler(SecretMutateContext? mutateCtx)
        => new(
            new InMemoryRepository(mutateCtx: mutateCtx),
            CreateAuthService(),
            new FixedClock());

    // ─── Context builders ─────────────────────────────────────────────────────

    private static SecretReadContext CreateReadCtx(string secretName, string readerSid)
        => new(
            VaultId: VaultId,
            VaultName: VaultName,
            OwnerSid: VaultOwnerGroupSid,
            ContributorSid: VaultContributorGroupSid,
            Thumbprint: "TEST-THUMBPRINT",
            BindingId: BindingId,
            SecretId: Guid.NewGuid(),
            SecretName: secretName,
            ReaderSid: readerSid,
            Ciphertext: [1, 2],
            Nonce: [3, 4],
            EncryptedDek: [5, 6],
            Version: [1, 2, 3],
            CreatedAt: FixedDate,
            ModifiedAt: FixedDate);

    private static SecretListProjection CreateListProjection(string secretName, string readerSid)
        => new(
            VaultId: VaultId,
            VaultName: VaultName,
            OwnerSid: VaultOwnerGroupSid,
            ContributorSid: VaultContributorGroupSid,
            SecretName: secretName,
            ReaderSid: readerSid,
            CreatedAt: FixedDate,
            ModifiedAt: FixedDate,
            IsDeleted: false);

    private static SecretWriteContext CreateWriteCtx(Guid? secretId)
        => new(
            VaultId: VaultId,
            VaultName: VaultName,
            OwnerSid: VaultOwnerGroupSid,
            ContributorSid: VaultContributorGroupSid,
            Thumbprint: "TEST-THUMBPRINT",
            BindingId: BindingId,
            SecretId: secretId,
            ReaderSid: BobSid,
            Ciphertext: [1],
            Nonce: [2],
            EncryptedDek: [3],
            Version: [1, 2, 3]);

    private static SecretMutateContext CreateMutateCtx(bool isDeleted)
        => new(
            VaultId: VaultId,
            VaultName: VaultName,
            OwnerSid: VaultOwnerGroupSid,
            ContributorSid: VaultContributorGroupSid,
            SecretId: SecretId,
            SecretName: "existing-secret",
            Version: [1, 2, 3],
            IsDeleted: isDeleted,
            ModifiedAt: FixedDate);

    // ─── Shared fakes ─────────────────────────────────────────────────────────

    /// <summary>
    /// A single unified in-memory repository that routes each handler's query to the
    /// pre-configured context supplied at construction time. Methods not required by
    /// the handler under test throw <see cref="NotSupportedException"/> so a test fails
    /// loudly if it exercises an unexpected code path.
    /// </summary>
    private sealed class InMemoryRepository(
        SecretReadContext? readCtx = null,
        IReadOnlyList<SecretListProjection>? listProjections = null,
        SecretWriteContext? writeCtx = null,
        SecretMutateContext? mutateCtx = null) : ISecretRepository
    {
        public Task<IReadOnlyList<SecretReadContext>> GetAllActiveReadContextsAsync(string vaultName, CancellationToken cancellationToken = default)
            => readCtx is null
                ? Task.FromResult<IReadOnlyList<SecretReadContext>>([])
                : Task.FromResult<IReadOnlyList<SecretReadContext>>([readCtx]);

        public Task<SecretReadContext?> GetSecretReadContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => Task.FromResult(readCtx);

        public Task<SecretWriteContext?> GetSecretWriteContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => Task.FromResult(writeCtx);

        public Task<SecretMutateContext?> GetSecretMutateContextAsync(string vaultName, string secretName, bool findDeleted, CancellationToken cancellationToken = default)
            => Task.FromResult(mutateCtx);

        public Task<IReadOnlyList<SecretListProjection>> ListByVaultNameAsync(string vaultName, bool showDeleted, string? nameFilter, CancellationToken cancellationToken = default)
            => Task.FromResult(listProjections ?? (IReadOnlyList<SecretListProjection>)[]);

        public Task<SecretWriteResult> CreateAndReturnAsync(Secret secret, CancellationToken cancellationToken = default)
        {
            var writeResult = new SecretWriteResult(
                SecretName: secret.SecretName,
                Version: [1, 2, 3],
                CreatedAt: secret.CreatedAt,
                ModifiedAt: secret.ModifiedAt);
            return Task.FromResult(writeResult);
        }

        public Task<SecretWriteResult> UpdateAndReturnAsync(
            Guid secretId,
            byte[] ciphertext,
            byte[] nonce,
            byte[] encryptedDek,
            string readerSid,
            string modifiedBy,
            DateTime modifiedAt,
            CancellationToken cancellationToken = default)
        {
            var writeResult = new SecretWriteResult(
                SecretName: "existing-secret",
                Version: [4, 5, 6],
                CreatedAt: FixedDate,
                ModifiedAt: modifiedAt);
            return Task.FromResult(writeResult);
        }

        public Task<SecretWriteResult> RestoreAndReturnAsync(
            Guid secretId,
            string modifiedBy,
            DateTime modifiedAt,
            CancellationToken cancellationToken = default)
        {
            var writeResult = new SecretWriteResult(
                SecretName: "deleted-secret",
                Version: [4, 5, 6],
                CreatedAt: FixedDate,
                ModifiedAt: modifiedAt);
            return Task.FromResult(writeResult);
        }

        public Task SoftDeleteAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task CreateAsync(Secret secret, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<Secret?> GetByVaultAndNameAsync(Guid vaultId, string secretName) => throw new NotSupportedException();
        public Task<Secret?> GetByIdAsync(Guid secretId) => throw new NotSupportedException();
        public Task<IReadOnlyList<Secret>> ListByVaultIdAsync(Guid vaultId) => throw new NotSupportedException();
        public Task<bool> ExistsByVaultAndNameAsync(Guid vaultId, string secretName) => throw new NotSupportedException();
        public Task UpdateAsync(Secret secret) => throw new NotSupportedException();
        public Task DeleteSoftDeletedByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task DeleteByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class FakeSecretCryptoService : ISecretCryptoService
    {
        public Task<EncryptedSecretMaterial> EncryptAsync(
            string plaintext,
            string thumbprint,
            Guid certificateBindingId,
            CancellationToken cancellationToken = default)
            => Task.FromResult(new EncryptedSecretMaterial([0x01], [0x02], [0x03]));

        public Task<SelfDestructSecret> DecryptAsync(
            string thumbprint,
            Guid certificateBindingId,
            byte[] encryptedDek,
            byte[] nonce,
            byte[] ciphertext,
            CancellationToken cancellationToken = default)
        {
            var bytes = "decrypted-value"u8.ToArray();
            var buffer = new PinnedBuffer<byte>(bytes.Length);
            bytes.CopyTo(buffer.Span);
            return Task.FromResult(new SelfDestructSecret(buffer));
        }
    }

    /// <summary>
    /// Resolves every group name to <see cref="VaultContributorGroupSid"/> so that
    /// CreateSecret and UpdateSecret can complete normally when the caller is authorized.
    /// </summary>
    private sealed class PassthroughReaderGroupResolver : IReaderGroupResolver
    {
        public ReaderGroupResolution Resolve(string? readerGroup)
            => ReaderGroupResolution.Success(VaultContributorGroupSid);
    }

    private sealed class FixedClock : IClock
    {
        public DateTime UtcNow => FixedDate;
    }
}
