// <copyright file="UpdateSecretCommandHandlerTests.cs" company="Acme">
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

using CqrsUpdateSecretCommand = Vault.Core.Models.Cqrs.UpdateSecretCommand;

public class UpdateSecretCommandHandlerTests
{
    private const string VaultName = "vault-a";
    private const string OwnerSid = "S-1-5-32-500";
    private const string ContributorSid = "S-1-5-32-501";
    private static readonly Guid VaultId = Guid.Parse("dddddddd-dddd-dddd-dddd-dddddddddddd");
    private static readonly Guid SecretId = Guid.Parse("44444444-4444-4444-4444-444444444444");
    private static readonly Guid BindingId = Guid.Parse("55555555-5555-5555-5555-555555555555");

    [Fact]
    public async Task HandleAsync_WhenVaultNotFound_ReturnsNotFound()
    {
        var secretRepository = new FakeSecretRepository(ctx: null);
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), value: "new-value", readerGroup: null, ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("vault.not_found", result.ErrorInfo?.Code);
        Assert.Equal(0, secretRepository.UpdateCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenSecretNotFound_ReturnsNotFound()
    {
        var ctxWithNoSecret = CreateWriteContext() with { SecretId = null };
        var secretRepository = new FakeSecretRepository(ctxWithNoSecret);
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), value: "new-value", readerGroup: null, ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.not_found", result.ErrorInfo?.Code);
        Assert.Equal(0, secretRepository.UpdateCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenUnauthorized_ReturnsForbidden()
    {
        var secretRepository = new FakeSecretRepository(CreateWriteContext());
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerSid: "S-1-5-32-999"), value: "new-value", readerGroup: null, ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(0, secretRepository.UpdateCalls);
        Assert.Equal(0, crypto.EncryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenIfMatchMismatch_ReturnsConflict()
    {
        var secretRepository = new FakeSecretRepository(CreateWriteContext());
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), value: "new-value", readerGroup: null, ifMatch: "W/\"mismatch\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("concurrency.etag_mismatch", result.ErrorInfo?.Code);
        Assert.Equal(0, secretRepository.UpdateCalls);
        Assert.Equal(0, crypto.EncryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenValueProvided_EncryptsAndUpdatesSecret()
    {
        var secretRepository = new FakeSecretRepository(CreateWriteContext());
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), value: "new-value", readerGroup: null, ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal(1, secretRepository.UpdateCalls);
        Assert.Equal(1, crypto.EncryptCalls);
        Assert.Equal("W/\"CQkJ\"", result.Value?.ETag);
    }

    [Fact]
    public async Task HandleAsync_WhenReaderGroupProvided_UpdatesReaderWithoutEncryption()
    {
        var secretRepository = new FakeSecretRepository(CreateWriteContext());
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-777"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), value: null, readerGroup: "Readers", ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal(1, secretRepository.UpdateCalls);
        Assert.Equal(0, crypto.EncryptCalls);
        Assert.Equal("S-1-5-32-777", secretRepository.LastReaderSid);
    }

    [Fact]
    public async Task HandleAsync_WhenReaderGroupInvalid_ReturnsBadRequest()
    {
        var secretRepository = new FakeSecretRepository(CreateWriteContext());
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Failure("group not found"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), value: null, readerGroup: "BadGroup", ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("reader_group.invalid", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
        Assert.Equal(0, secretRepository.UpdateCalls);
        Assert.Equal(0, crypto.EncryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenNeitherValueNorReaderGroupProvided_UpdatesWithExistingData()
    {
        var secretRepository = new FakeSecretRepository(CreateWriteContext());
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]), value: null, readerGroup: null, ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal(1, secretRepository.UpdateCalls);
        Assert.Equal(0, crypto.EncryptCalls);
        Assert.Equal("S-1-5-32-510", secretRepository.LastReaderSid);
    }

    [Fact]
    public async Task HandleAsync_WhenCallerIdentityIsEmpty_StoresUnknownAsModifiedBy()
    {
        var secretRepository = new FakeSecretRepository(CreateWriteContext());
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerGroupSids: [ContributorSid]) with { CallerIdentity = " " }, value: "new-value", readerGroup: null, ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.True(result.IsSuccess);
        Assert.Equal("unknown", secretRepository.LastModifiedBy);
    }

    [Fact]
    public async Task HandleAsync_WhenSecretMissing_AndUnauthorized_ReturnsForbidden()
    {
        // Oracle closure: unauthorized caller receives 403, not 404, so they cannot
        // determine whether the secret exists.
        var ctxWithNoSecret = CreateWriteContext() with { SecretId = null };
        var secretRepository = new FakeSecretRepository(ctxWithNoSecret);
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(secretRepository, crypto, ReaderGroupResolution.Success("S-1-5-32-510"));

        var command = CreateCommand(CreateContext(callerSid: "S-1-5-32-999"), value: "new-value", readerGroup: null, ifMatch: "W/\"AQID\"");
        var result = await handler.HandleAsync(command);

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
        Assert.Equal(0, secretRepository.UpdateCalls);
    }

    private static UpdateSecretCommandHandler CreateHandler(
        FakeSecretRepository secretRepository,
        FakeSecretCryptoService crypto,
        ReaderGroupResolution readerResolution)
    {
        return new UpdateSecretCommandHandler(
            secretRepository,
            new AuthorizationService(new IdentityContextService(new ActiveDirectoryService())),
            new FakeReaderGroupResolver(readerResolution),
            crypto,
            new ConcurrencyService(),
            new FixedClock());
    }

    private static CqrsUpdateSecretCommand CreateCommand(RequestContext context, string? value, string? readerGroup, string ifMatch)
        => new(VaultName, "db-password", value, readerGroup, ifMatch, context);

    private static RequestContext CreateContext(string? callerSid = null, IReadOnlyList<string>? callerGroupSids = null)
        => new(
            CallerIdentity: "user@contoso.local",
            CallerSid: callerSid ?? "S-1-5-32-999",
            CallerGroupSids: callerGroupSids ?? Array.Empty<string>(),
            CorrelationId: "corr-update",
            RemoteIp: "127.0.0.1",
            ApiVersion: "v1");

    private static SecretWriteContext CreateWriteContext()
        => new(
            VaultId: VaultId,
            VaultName: VaultName,
            OwnerSid: OwnerSid,
            ContributorSid: ContributorSid,
            Thumbprint: "THUMB",
            BindingId: BindingId,
            SecretId: SecretId,
            ReaderSid: "S-1-5-32-510",
            Ciphertext: [1],
            Nonce: [2],
            EncryptedDek: [3],
            Version: [1, 2, 3]);

    private sealed class FakeSecretRepository(SecretWriteContext? ctx) : ISecretRepository
    {
        public int UpdateCalls { get; private set; }

        public string? LastReaderSid { get; private set; }

        public string? LastModifiedBy { get; private set; }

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
            => throw new NotSupportedException();

        public Task<SecretWriteResult> UpdateAndReturnAsync(Guid secretId, byte[] ciphertext, byte[] nonce, byte[] encryptedDek, string readerSid, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
        {
            UpdateCalls++;
            LastReaderSid = readerSid;
            LastModifiedBy = modifiedBy;
            var result = new SecretWriteResult(
                SecretName: "db-password",
                Version: [9, 9, 9],
                CreatedAt: new DateTime(2026, 02, 20, 00, 00, 00, DateTimeKind.Utc),
                ModifiedAt: new DateTime(2026, 02, 22, 12, 00, 00, DateTimeKind.Utc));
            return Task.FromResult(result);
        }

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
            return Task.FromResult(new EncryptedSecretMaterial([4], [5], [6]));
        }

        public Task<Vault.Common.Security.SelfDestructSecret> DecryptAsync(string thumbprint, Guid certificateBindingId, byte[] encryptedDek, byte[] nonce, byte[] ciphertext, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    private sealed class FixedClock : IClock
    {
        public DateTime UtcNow => new(2026, 02, 22, 12, 00, 00, DateTimeKind.Utc);
    }
}

