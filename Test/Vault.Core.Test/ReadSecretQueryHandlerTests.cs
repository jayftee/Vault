// <copyright file="ReadSecretQueryHandlerTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text;

using Vault.Common.Security;
using Vault.Core.Contracts;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Core.Services;
using Vault.Core.Services.Cqrs;
using Vault.Data.Interfaces;
using Vault.Data.Models;

namespace Vault.Core.Test;

public class ReadSecretQueryHandlerTests
{
    private const string VaultName = "vault-a";
    private const string OwnerSid = "S-1-5-32-500";
    private const string ContributorSid = "S-1-5-32-501";
    private const string ReaderSid = "S-1-5-32-502";
    private static readonly Guid VaultId = Guid.Parse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb");
    private static readonly Guid SecretId = Guid.Parse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
    private static readonly Guid BindingId = Guid.Parse("cccccccc-cccc-cccc-cccc-cccccccccccc");

    [Fact]
    public async Task HandleAsync_WhenContextMissing_ReturnsNotFound()
    {
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(context: null, crypto);

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "db-password", CreateContext(callerGroupSids: [ContributorSid])));

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.not_found", result.ErrorInfo?.Code);
        Assert.Equal(404, result.StatusCode);
        Assert.Equal(0, crypto.DecryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenUnauthorized_ReturnsForbidden_AndDoesNotDecrypt()
    {
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(context: CreateReadContext("db-password", ReaderSid), crypto);

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "db-password", CreateContext(callerSid: "S-1-5-32-999")));

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
        Assert.Equal(0, crypto.DecryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenAuthorized_DecryptsAndReturnsResponse()
    {
        var crypto = new FakeSecretCryptoService { DecryptedValue = "super-secret" };
        var handler = CreateHandler(context: CreateReadContext("db-password", ReaderSid), crypto);

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "db-password", CreateContext(callerGroupSids: [ContributorSid])));

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Value);
        Assert.Equal("db-password", result.Value!.Name);
        Assert.Equal("W/\"Bwg=\"", result.Value.ETag);
        Assert.Equal(1, crypto.DecryptCalls);

        // Consume via ConsumeBytes — no CLR string is materialised in production code;
        // we allow it here only for test assertion purposes.
        string? consumed = null;
        result.Value.PlaintextValue.ConsumeBytes(bytes => consumed = Encoding.UTF8.GetString(bytes));
        Assert.Equal("super-secret", consumed);

        result.Value.Dispose();
    }

    [Fact]
    public async Task HandleAsync_WhenCallerIsDirectReader_DecryptsAndReturnsResponse()
    {
        var crypto = new FakeSecretCryptoService { DecryptedValue = "super-secret" };
        var handler = CreateHandler(context: CreateReadContext("db-password", ReaderSid), crypto);

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "db-password", CreateContext(callerSid: ReaderSid)));

        Assert.True(result.IsSuccess);
        Assert.Equal("db-password", result.Value!.Name);
        Assert.Equal(1, crypto.DecryptCalls);

        result.Value.Dispose();
    }

    [Fact]
    public async Task HandleAsync_PlaintextSelfDestructs_AfterConsumeBytes()
    {
        var crypto = new FakeSecretCryptoService { DecryptedValue = "secret-value" };
        var handler = CreateHandler(context: CreateReadContext("db-password", ReaderSid), crypto);

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "db-password", CreateContext(callerGroupSids: [ContributorSid])));

        Assert.True(result.IsSuccess);
        result.Value!.PlaintextValue.ConsumeBytes(_ => { }); // first read — zeroes buffer

        // Second call must throw — buffer has self-destructed
        Assert.Throws<InvalidOperationException>(
            () => result.Value.PlaintextValue.ConsumeBytes(_ => { }));

        result.Value.Dispose();
    }

    [Fact]
    public async Task HandleAsync_WhenVaultFoundButSecretMissing_AndUnauthorized_ReturnsForbidden()
    {
        // Oracle closure: an unauthorized caller must receive 403, not 404, so they cannot
        // distinguish "secret exists but I lack access" from "no such secret".
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(context: CreateVaultOnlyReadContext(), crypto);

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "db-password", CreateContext(callerSid: "S-1-5-32-999")));

        Assert.False(result.IsSuccess);
        Assert.Equal("authorization.forbidden", result.ErrorInfo?.Code);
        Assert.Equal(403, result.StatusCode);
        Assert.Equal(0, crypto.DecryptCalls);
    }

    [Fact]
    public async Task HandleAsync_WhenVaultFoundButSecretMissing_AndAuthorized_ReturnsNotFound()
    {
        // Authorized caller (contributor) correctly receives 404 when the secret genuinely
        // does not exist — they have the right to know the secret is absent.
        var crypto = new FakeSecretCryptoService();
        var handler = CreateHandler(context: CreateVaultOnlyReadContext(), crypto);

        var result = await handler.HandleAsync(new ReadSecretQuery(VaultName, "db-password", CreateContext(callerGroupSids: [ContributorSid])));

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.not_found", result.ErrorInfo?.Code);
        Assert.Equal(404, result.StatusCode);
        Assert.Equal(0, crypto.DecryptCalls);
    }

    private static ReadSecretQueryHandler CreateHandler(SecretReadContext? context, FakeSecretCryptoService crypto)
    {
        var authorizationService = new AuthorizationService(new IdentityContextService(new ActiveDirectoryService()));
        var concurrencyService = new ConcurrencyService();

        return new ReadSecretQueryHandler(
            new FakeSecretRepository(context),
            authorizationService,
            crypto,
            concurrencyService);
    }

    private static RequestContext CreateContext(string? callerSid = null, IReadOnlyList<string>? callerGroupSids = null)
        => new(
            CallerIdentity: "user@contoso.local",
            CallerSid: callerSid ?? "S-1-5-32-999",
            CallerGroupSids: callerGroupSids ?? Array.Empty<string>(),
            CorrelationId: "corr-read",
            RemoteIp: "127.0.0.1",
            ApiVersion: "v1");

    private static SecretReadContext CreateReadContext(string secretName, string readerSid)
        => new(
            VaultId: VaultId,
            VaultName: VaultName,
            OwnerSid: OwnerSid,
            ContributorSid: ContributorSid,
            Thumbprint: "THUMB",
            BindingId: BindingId,
            SecretId: SecretId,
            SecretName: secretName,
            ReaderSid: readerSid,
            Ciphertext: [1, 2],
            Nonce: [3, 4],
            EncryptedDek: [5, 6],
            Version: [7, 8],
            CreatedAt: new DateTime(2026, 02, 20, 00, 00, 00, DateTimeKind.Utc),
            ModifiedAt: new DateTime(2026, 02, 21, 00, 00, 00, DateTimeKind.Utc));

    // Simulates vault+key found (ctx non-null) but secret row absent (SecretId = null).
    private static SecretReadContext CreateVaultOnlyReadContext()
        => new(
            VaultId: VaultId,
            VaultName: VaultName,
            OwnerSid: OwnerSid,
            ContributorSid: ContributorSid,
            Thumbprint: "THUMB",
            BindingId: BindingId,
            SecretId: null,
            SecretName: null,
            ReaderSid: null,
            Ciphertext: null,
            Nonce: null,
            EncryptedDek: null,
            Version: null,
            CreatedAt: null,
            ModifiedAt: null);

    private sealed class FakeSecretRepository(SecretReadContext? ctx) : ISecretRepository
    {
        public Task<IReadOnlyList<SecretReadContext>> GetAllActiveReadContextsAsync(string vaultName, CancellationToken cancellationToken = default)
            => ctx is null
                ? Task.FromResult<IReadOnlyList<SecretReadContext>>([])
                : Task.FromResult<IReadOnlyList<SecretReadContext>>([ctx]);

        public Task<SecretReadContext?> GetSecretReadContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => Task.FromResult(ctx);

        public Task<SecretWriteContext?> GetSecretWriteContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SecretMutateContext?> GetSecretMutateContextAsync(string vaultName, string secretName, bool findDeleted, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<IReadOnlyList<SecretListProjection>> ListByVaultNameAsync(string vaultName, bool showDeleted, string? nameFilter, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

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

    private sealed class FakeSecretCryptoService : ISecretCryptoService
    {
        public int DecryptCalls { get; private set; }

        public string DecryptedValue { get; set; } = "plaintext";

        public Task<EncryptedSecretMaterial> EncryptAsync(string plaintext, string thumbprint, Guid certificateBindingId, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<SelfDestructSecret> DecryptAsync(string thumbprint, Guid certificateBindingId, byte[] encryptedDek, byte[] nonce, byte[] ciphertext, CancellationToken cancellationToken = default)
        {
            DecryptCalls++;
            var source = Encoding.UTF8.GetBytes(DecryptedValue);
            var buffer = new PinnedBuffer<byte>(source.Length);
            source.CopyTo(buffer.Span);
            return Task.FromResult(new SelfDestructSecret(buffer));
        }
    }
}

