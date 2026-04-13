// <copyright file="SoftDeleteSecretCommandHandlerTests.cs" company="Acme">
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

using CqrsSoftDeleteSecretCommand = Vault.Core.Models.Cqrs.SoftDeleteSecretCommand;

public class SoftDeleteSecretCommandHandlerTests
{
    private const string VaultName = "vault-a";
    private const string OwnerSid = "S-1-5-32-500";
    private const string ContributorSid = "S-1-5-32-501";
    private static readonly Guid VaultId = Guid.Parse("eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee");
    private static readonly Guid SecretId = Guid.Parse("11111111-1111-1111-1111-111111111111");

    [Fact]
    public async Task HandleAsync_WhenSecretNotFound_ReturnsNotFound()
    {
        var secretRepository = new FakeSecretRepository(ctx: null);
        var handler = CreateHandler(secretRepository);

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.not_found", result.ErrorInfo?.Code);
        Assert.Equal(404, result.StatusCode);
        Assert.Equal(0, secretRepository.SoftDeleteCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenUnauthorized_ReturnsForbidden()
    {
        var secretRepository = new FakeSecretRepository(CreateMutateContext());
        var handler = CreateHandler(secretRepository);

        var command = CreateCommand(CreateContext(callerSid: "S-1-5-32-999"), ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(0, secretRepository.SoftDeleteCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenIfMatchMismatch_ReturnsConflict()
    {
        var secretRepository = new FakeSecretRepository(CreateMutateContext());
        var handler = CreateHandler(secretRepository);

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), ifMatch: "W/\"mismatch\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("concurrency.etag_mismatch", result.ErrorInfo?.Code);
        Assert.Equal(0, secretRepository.SoftDeleteCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenAuthorizedAndMatched_DeletesSecret()
    {
        var secretRepository = new FakeSecretRepository(CreateMutateContext());
        var handler = CreateHandler(secretRepository);

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.True(result.Value);
        Assert.Equal(1, secretRepository.SoftDeleteCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenCallerIdentityIsEmpty_UsesUnknownAsModifiedBy()
    {
        var secretRepository = new FakeSecretRepository(CreateMutateContext());
        var handler = CreateHandler(secretRepository);

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]) with { CallerIdentity = " " }, ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal("unknown", secretRepository.LastModifiedBy);
    }

    [Fact]
    public async Task HandleAsync_WhenVaultFoundButSecretMissing_AndUnauthorized_ReturnsForbidden()
    {
        // Oracle closure: unauthorized caller receives 403, not 404.
        var ctxVaultOnly = CreateMutateContext() with { SecretId = null, SecretName = null, Version = null, IsDeleted = null, ModifiedAt = null };
        var secretRepository = new FakeSecretRepository(ctxVaultOnly);
        var handler = CreateHandler(secretRepository);

        var command = CreateCommand(CreateContext(callerSid: "S-1-5-32-999"), ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
        Assert.Equal(0, secretRepository.SoftDeleteCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenVaultFoundButSecretMissing_AndAuthorized_ReturnsNotFound()
    {
        // Authorized contributor correctly receives 404 when the secret genuinely does not exist.
        var ctxVaultOnly = CreateMutateContext() with { SecretId = null, SecretName = null, Version = null, IsDeleted = null, ModifiedAt = null };
        var secretRepository = new FakeSecretRepository(ctxVaultOnly);
        var handler = CreateHandler(secretRepository);

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.not_found", result.ErrorInfo?.Code);
        Assert.Equal(404, result.StatusCode);
        Assert.Equal(0, secretRepository.SoftDeleteCalls);
    }

    private static SoftDeleteSecretCommandHandler CreateHandler(FakeSecretRepository secretRepository)
    {
        return new SoftDeleteSecretCommandHandler(
            secretRepository,
            new AuthorizationService(new IdentityContextService(new ActiveDirectoryService())),
            new ConcurrencyService(),
            new FixedClock());
    }

    private static CqrsSoftDeleteSecretCommand CreateCommand(RequestContext context, string ifMatch)
        => new(VaultName, "db-password", ifMatch, context);

    private static RequestContext CreateContext(string? callerSid = null, IReadOnlyList<string>? callerGroupSids = null)
        => new(
            CallerIdentity: "user@contoso.local",
            CallerSid: callerSid ?? "S-1-5-32-999",
            CallerGroupSids: callerGroupSids ?? Array.Empty<string>(),
            CorrelationId: "corr-delete",
            RemoteIp: "127.0.0.1",
            ApiVersion: "v1");

    private static SecretMutateContext CreateMutateContext()
        => new(
            VaultId: VaultId,
            VaultName: VaultName,
            OwnerSid: OwnerSid,
            ContributorSid: ContributorSid,
            SecretId: SecretId,
            SecretName: "db-password",
            Version: [1, 2, 3],
            IsDeleted: false,
            ModifiedAt: new DateTime(2026, 02, 21, 00, 00, 00, DateTimeKind.Utc));

    private sealed class FakeSecretRepository(SecretMutateContext? ctx) : ISecretRepository
    {
        public int SoftDeleteCalls { get; private set; }

        public string? LastModifiedBy { get; private set; }

        public Task<SecretReadContext?> GetSecretReadContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyList<SecretReadContext>> GetAllActiveReadContextsAsync(string vaultName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretWriteContext?> GetSecretWriteContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretMutateContext?> GetSecretMutateContextAsync(string vaultName, string secretName, bool findDeleted, CancellationToken cancellationToken = default)
            => Task.FromResult(ctx);

        public Task<IReadOnlyList<SecretListProjection>> ListByVaultNameAsync(string vaultName, bool showDeleted, string? nameFilter, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretWriteResult> CreateAndReturnAsync(Secret secret, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretWriteResult> UpdateAndReturnAsync(Guid secretId, byte[] ciphertext, byte[] nonce, byte[] encryptedDek, string readerSid, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretWriteResult> RestoreAndReturnAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task CreateAsync(Secret secretRow, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<Secret?> GetByVaultAndNameAsync(Guid vaultId, string secretName) => throw new NotSupportedException();

        public Task<Secret?> GetByIdAsync(Guid secretId) => throw new NotSupportedException();

        public Task<IReadOnlyList<Secret>> ListByVaultIdAsync(Guid vaultId) => throw new NotSupportedException();

        public Task<bool> ExistsByVaultAndNameAsync(Guid vaultId, string secretName) => throw new NotSupportedException();

        public Task SoftDeleteAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
        {
            SoftDeleteCalls++;
            LastModifiedBy = modifiedBy;
            return Task.CompletedTask;
        }

        public Task UpdateAsync(Secret secretRow) => throw new NotSupportedException();
        public Task DeleteSoftDeletedByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task DeleteByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class FixedClock : IClock
    {
        public DateTime UtcNow => new(2026, 02, 22, 12, 00, 00, DateTimeKind.Utc);
    }
}

