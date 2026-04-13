// <copyright file="CreateSecretCommandHandlerTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Core.Services;
using Vault.Core.Services.Cqrs;
using Vault.Data.Interfaces;
using Vault.Data.Models;

namespace Vault.Core.Test;

using CqrsCreateSecretCommand = Vault.Core.Models.Cqrs.CreateSecretCommand;

public class CreateSecretCommandHandlerTests
{
    private const string VaultName = "vault-a";
    private const string OwnerSid = "S-1-5-32-500";
    private const string ContributorSid = "S-1-5-32-501";
    private static readonly Guid VaultId = Guid.Parse("cccccccc-cccc-cccc-cccc-cccccccccccc");
    private static readonly Guid BindingId = Guid.Parse("dddddddd-dddd-dddd-dddd-dddddddddddd");

    [Fact]
    public async Task HandleAsync_WhenVaultNotFound_ReturnsNotFound()
    {
        var secretRepository = new FakeSecretRepository(ctx: null);
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]));
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("vault.not_found", result.ErrorInfo?.Code);
        Assert.Equal(404, result.StatusCode);
        Assert.Equal(0, secretRepository.CreateAndReturnCalls);
        Assert.Equal(0, crypto.EncryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenCallerUnauthorized_ReturnsForbidden()
    {
        var secretRepository = new FakeSecretRepository(ctx: CreateWriteContext(secretId: null));
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerSid: "S-1-5-32-999"));
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
        Assert.Equal(0, secretRepository.CreateAndReturnCalls);
        Assert.Equal(0, crypto.EncryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenSecretAlreadyExists_ReturnsConflict()
    {
        var secretRepository = new FakeSecretRepository(ctx: CreateWriteContext(secretId: Guid.NewGuid()));
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]));
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.duplicate", result.ErrorInfo?.Code);
        Assert.Equal(409, result.StatusCode);
        Assert.Equal(0, secretRepository.CreateAndReturnCalls);
        Assert.Equal(0, crypto.EncryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenReaderGroupInvalid_ReturnsBadRequest()
    {
        var secretRepository = new FakeSecretRepository(ctx: CreateWriteContext(secretId: null));
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Failure("group not found"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]));
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("reader_group.invalid", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
        Assert.Equal(0, secretRepository.CreateAndReturnCalls);
        Assert.Equal(0, crypto.EncryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenAuthorized_CreatesEncryptedSecretAndReturnsResponse()
    {
        var secretRepository = new FakeSecretRepository(ctx: CreateWriteContext(secretId: null));
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]));
        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Value);
        Assert.Equal("db-password", result.Value!.Name);
        Assert.StartsWith("W/\"", result.Value.ETag, StringComparison.Ordinal);
        Assert.Equal(1, secretRepository.CreateAndReturnCalls);
        Assert.Equal(1, crypto.EncryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenReaderGroupResolvesToEmptySid_FallsBackToContributorSid()
    {
        var secretRepository = new FakeSecretRepository(ctx: CreateWriteContext(secretId: null));
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success(string.Empty));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]));
        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal(1, secretRepository.CreateAndReturnCalls);
        Assert.Equal(ContributorSid, secretRepository.LastReaderSid);
    }

    [Fact]
    public async Task HandleAsync_WhenCallerIdentityIsEmpty_StoresUnknownAsCreatedBy()
    {
        var secretRepository = new FakeSecretRepository(ctx: CreateWriteContext(secretId: null));
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]) with { CallerIdentity = " " });
        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal("unknown", secretRepository.LastCreatedBy);
    }

    private static CreateSecretCommandHandler CreateHandler(
        FakeSecretRepository secretRepository,
        FakeSecretCryptoService crypto,
        ReaderGroupResolution readerResolution)
    {
        return new CreateSecretCommandHandler(
            secretRepository,
            new AuthorizationService(new IdentityContextService(new ActiveDirectoryService())),
            new FakeReaderGroupResolver(readerResolution),
            crypto,
            new ConcurrencyService(),
            new FixedClock());
    }

    private static CqrsCreateSecretCommand CreateCommand(RequestContext context)
        => new(VaultName, "db-password", "plaintext", "Readers", context);

    private static RequestContext CreateContext(string? callerSid = null, IReadOnlyList<string>? callerGroupSids = null)
        => new(
            CallerIdentity: "user@contoso.local",
            CallerSid: callerSid ?? "S-1-5-32-999",
            CallerGroupSids: callerGroupSids ?? Array.Empty<string>(),
            CorrelationId: "corr-create",
            RemoteIp: "127.0.0.1",
            ApiVersion: "v1");

    private static SecretWriteContext CreateWriteContext(Guid? secretId)
        => new(
            VaultId: VaultId,
            VaultName: VaultName,
            OwnerSid: OwnerSid,
            ContributorSid: ContributorSid,
            Thumbprint: "THUMB",
            BindingId: BindingId,
            SecretId: secretId,
            ReaderSid: secretId.HasValue ? "S-1-5-32-510" : null,
            Ciphertext: secretId.HasValue ? [1] : null,
            Nonce: secretId.HasValue ? [2] : null,
            EncryptedDek: secretId.HasValue ? [3] : null,
            Version: secretId.HasValue ? [1, 2, 3] : null);

    private sealed class FakeSecretRepository(SecretWriteContext? ctx) : ISecretRepository
    {
        public int CreateAndReturnCalls { get; private set; }

        public string? LastReaderSid { get; private set; }

        public string? LastCreatedBy { get; private set; }

        public Task<SecretReadContext?> GetSecretReadContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyList<SecretReadContext>> GetAllActiveReadContextsAsync(string vaultName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretWriteContext?> GetSecretWriteContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => Task.FromResult(ctx);

        public Task<SecretMutateContext?> GetSecretMutateContextAsync(string vaultName, string secretName, bool findDeleted, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyList<SecretListProjection>> ListByVaultNameAsync(string vaultName, bool showDeleted, string? nameFilter, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretWriteResult> CreateAndReturnAsync(Secret secret, CancellationToken cancellationToken = default)
        {
            CreateAndReturnCalls++;
            LastReaderSid = secret.ReaderSid;
            LastCreatedBy = secret.CreatedBy;
            var result = new SecretWriteResult(
                SecretName: secret.SecretName,
                Version: [1, 2, 3],
                CreatedAt: new DateTime(2026, 02, 22, 00, 00, 00, DateTimeKind.Utc),
                ModifiedAt: new DateTime(2026, 02, 22, 00, 00, 00, DateTimeKind.Utc));
            return Task.FromResult(result);
        }

        public Task<SecretWriteResult> UpdateAndReturnAsync(Guid secretId, byte[] ciphertext, byte[] nonce, byte[] encryptedDek, string readerSid, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretWriteResult> RestoreAndReturnAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task CreateAsync(Secret secret, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<Secret?> GetByVaultAndNameAsync(Guid vaultId, string secretName) => throw new NotSupportedException();

        public Task<Secret?> GetByIdAsync(Guid secretId) => throw new NotSupportedException();

        public Task<IReadOnlyList<Secret>> ListByVaultIdAsync(Guid vaultId) => throw new NotSupportedException();

        public Task<bool> ExistsByVaultAndNameAsync(Guid vaultId, string secretName) => throw new NotSupportedException();

        public Task SoftDeleteAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task UpdateAsync(Secret secret) => throw new NotSupportedException();
        public Task DeleteSoftDeletedByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task DeleteByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class FakeReaderGroupResolver(ReaderGroupResolution resolution) : IReaderGroupResolver
    {
        public ReaderGroupResolution Resolve(string? readerGroup) => resolution;
    }

    private sealed class FakeSecretCryptoService : ISecretCryptoService
    {
        public int EncryptCalls { get; private set; }

        public Task<EncryptedSecretMaterial> EncryptAsync(string plaintext, string thumbprint, Guid certificateBindingId, CancellationToken cancellationToken = default)
        {
            EncryptCalls++;
            return Task.FromResult(new EncryptedSecretMaterial([9], [8], [7]));
        }

        public Task<Vault.Common.Security.SelfDestructSecret> DecryptAsync(string thumbprint, Guid certificateBindingId, byte[] encryptedDek, byte[] nonce, byte[] ciphertext, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    private sealed class FixedClock : IClock
    {
        public DateTime UtcNow => new(2026, 02, 22, 12, 00, 00, DateTimeKind.Utc);
    }
}

