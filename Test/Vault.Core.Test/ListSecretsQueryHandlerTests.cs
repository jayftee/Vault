// <copyright file="ListSecretsQueryHandlerTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Core.Services;
using Vault.Core.Services.Cqrs;
using Vault.Data.Interfaces;
using Vault.Data.Models;

namespace Vault.Core.Test;

public class ListSecretsQueryHandlerTests
{
    private const string VaultName = "vault-a";
    private const string OwnerSid = "S-1-5-32-500";
    private const string ContributorSid = "S-1-5-32-501";
    private const string ReaderSid1 = "S-1-5-32-502";
    private const string ReaderSid2 = "S-1-5-32-503";
    private static readonly Guid VaultId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");

    [Fact]
    public async Task HandleAsync_WhenVaultNotFound_ReturnsEmptyList()
    {
        var handler = CreateHandler([]);
        var query = CreateQuery(CreateContext(callerGroupSids: [ContributorSid]));

        var result = await handler.HandleAsync(query);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Value);
        Assert.Empty(result.Value!.Items);
        Assert.Equal(0, result.Value.Total);
    }

    [Fact]
    public async Task HandleAsync_WhenCallerIsContributor_ReturnsAllFilteredSecrets()
    {
        IReadOnlyList<SecretListProjection> projections =
        [
            CreateProjection("db-password", ReaderSid1),
            CreateProjection("api-key", ReaderSid2),
        ];

        var handler = CreateHandler(projections);
        var query = CreateQuery(
            CreateContext(callerGroupSids: [ContributorSid]),
            limit: 50,
            offset: 0,
            nameFilter: null,
            showDeleted: false);

        var result = await handler.HandleAsync(query);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Value);
        Assert.Equal(2, result.Value!.Total);
        Assert.Equal(2, result.Value.Items.Count);
    }

    [Fact]
    public async Task HandleAsync_WhenCallerIsNotContributor_FiltersByReaderSid()
    {
        IReadOnlyList<SecretListProjection> projections =
        [
            CreateProjection("db-password", ReaderSid1),
            CreateProjection("api-key", ReaderSid2),
        ];

        var handler = CreateHandler(projections);
        var query = CreateQuery(CreateContext(callerSid: ReaderSid2));

        var result = await handler.HandleAsync(query);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Value);
        Assert.Single(result.Value!.Items);
        Assert.Equal("api-key", result.Value.Items[0].Name);
    }

    [Fact]
    public async Task HandleAsync_WhenCallerIsOwner_ReturnsForbidden()
    {
        IReadOnlyList<SecretListProjection> projections =
        [
            CreateProjection("db-password", ReaderSid1),
            CreateProjection("api-key", ReaderSid2),
        ];

        var handler = CreateHandler(projections);
        var query = CreateQuery(CreateContext(callerGroupSids: [OwnerSid]));

        var result = await handler.HandleAsync(query);

        Assert.False(result.IsSuccess);
        Assert.Equal(403, result.StatusCode);
        Assert.Equal("authorization.forbidden", result.ErrorInfo!.Code);
    }

    [Fact]
    public async Task HandleAsync_WhenOffsetApplied_SkipsItemsAndReturnsPaginatedSlice()
    {
        IReadOnlyList<SecretListProjection> projections =
        [
            CreateProjection("alpha", ReaderSid1),
            CreateProjection("bravo", ReaderSid1),
            CreateProjection("charlie", ReaderSid1),
        ];

        var handler = CreateHandler(projections);
        var query = CreateQuery(
            CreateContext(callerGroupSids: [ContributorSid]),
            limit: 2,
            offset: 1);

        var result = await handler.HandleAsync(query);

        Assert.True(result.IsSuccess);
        Assert.Equal(3, result.Value!.Total);
        Assert.Equal(2, result.Value.Items.Count);
        Assert.Equal("bravo", result.Value.Items[0].Name);
        Assert.Equal("charlie", result.Value.Items[1].Name);
    }

    private static ListSecretsQueryHandler CreateHandler(IReadOnlyList<SecretListProjection> projections)
    {
        var authorizationService = new AuthorizationService(new IdentityContextService(new ActiveDirectoryService()));
        return new ListSecretsQueryHandler(new FakeSecretRepository(projections), authorizationService);
    }

    private static ListSecretsQuery CreateQuery(
        RequestContext context,
        int limit = 50,
        int offset = 0,
        string? nameFilter = null,
        bool showDeleted = false)
        => new(VaultName, limit, offset, nameFilter, showDeleted, context);

    private static RequestContext CreateContext(string? callerSid = null, IReadOnlyList<string>? callerGroupSids = null)
        => new(
            CallerIdentity: "user@contoso.local",
            CallerSid: callerSid ?? "S-1-5-32-999",
            CallerGroupSids: callerGroupSids ?? Array.Empty<string>(),
            CorrelationId: "corr-list",
            RemoteIp: "127.0.0.1",
            ApiVersion: "v1");

    private static SecretListProjection CreateProjection(string secretName, string readerSid)
        => new(
            VaultId: VaultId,
            VaultName: VaultName,
            OwnerSid: OwnerSid,
            ContributorSid: ContributorSid,
            SecretName: secretName,
            ReaderSid: readerSid,
            CreatedAt: new DateTime(2026, 02, 20, 00, 00, 00, DateTimeKind.Utc),
            ModifiedAt: new DateTime(2026, 02, 21, 00, 00, 00, DateTimeKind.Utc),
            IsDeleted: false);

    private sealed class FakeSecretRepository(IReadOnlyList<SecretListProjection> projections) : ISecretRepository
    {
        public Task<IReadOnlyList<SecretReadContext>> GetAllActiveReadContextsAsync(string vaultName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretReadContext?> GetSecretReadContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretWriteContext?> GetSecretWriteContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretMutateContext?> GetSecretMutateContextAsync(string vaultName, string secretName, bool findDeleted, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyList<SecretListProjection>> ListByVaultNameAsync(string vaultName, bool showDeleted, string? nameFilter, CancellationToken cancellationToken = default)
            => Task.FromResult(projections);

        public Task<SecretWriteResult> CreateAndReturnAsync(Secret secret, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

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
}

