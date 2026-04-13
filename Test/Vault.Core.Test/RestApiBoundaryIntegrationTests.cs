using System.Text;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Core.Contracts;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Core.Services;
using Vault.Core.Services.Cqrs;
using Vault.Common.Security;
using Vault.RestApi;
using Vault.RestApi.Dto;
using Vault.RestApi.Handlers;

namespace Vault.Core.Test;

public class RestApiBoundaryIntegrationTests
{
    private const string VaultName = "my-vault123";

    [Fact]
    public async Task ListSecretsHandler_ForwardsRequestToBusinessService_AndReturnsOk()
    {
        var fakeService = new FakeSecretsService
        {
            ListResult = BusinessResult<ListSecretsResponse>.Success(
                new ListSecretsResponse([new SecretListItem("db-password", DateTime.UtcNow, DateTime.UtcNow, false)], 10, 0, 1)),
        };

        var handler = new ListSecretsHandler(fakeService, NullLogger<ListSecretsHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, 10, 0, "db", false, CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status200OK, status.StatusCode);
        Assert.Equal(VaultName, fakeService.LastVaultName);
        Assert.NotNull(fakeService.LastListRequest);
        Assert.Equal(10, fakeService.LastListRequest!.Limit);
    }

    [Fact]
    public async Task CreateSecretHandler_ForwardsCommandToBusinessService_AndSetsHeaders()
    {
        var fakeService = new FakeSecretsService
        {
            CreateResult = BusinessResult<CreateSecretResponse>.Success(
                new CreateSecretResponse("db-password", DateTime.UtcNow, DateTime.UtcNow, "W/\"AQID\"")),
        };

        var handler = new CreateSecretHandler(fakeService, NullLogger<CreateSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var request = new CreateSecretRequest
        {
            Name = "db-password",
            Value = "plaintext",
            ReaderGroup = "Readers",
        };

        var result = await handler.Handle(context, VaultName, request, CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status201Created, status.StatusCode);
        Assert.Equal("W/\"AQID\"", context.Response.Headers.ETag.ToString());
        // Location is written by Results.Created() when the pipeline executes the IResult,
        // not by the handler directly — so we don't assert it on the raw DefaultHttpContext here.
        Assert.NotNull(fakeService.LastCreateCommand);
        Assert.Equal("db-password", fakeService.LastCreateCommand!.Name);
    }

    [Fact]
    public async Task GetSecretHandler_OnBusinessFailure_ReturnsMappedStatusCode()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = BusinessResult<SecretDisposableResponse>.Failure("authorization.forbidden", "Forbidden", 403),
        };

        var handler = new GetSecretHandler(fakeService, NullLogger<GetSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", acceptHeader: null, CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status403Forbidden, status.StatusCode);
    }

    [Fact]
    public async Task GetSecretHandler_OnSuccess_SetsETagHeaderAndReturnsSecretJsonResult()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = MakeGetResult("db-password", "plaintext", "W/\"AQID\""),
        };

        var handler = new GetSecretHandler(fakeService, NullLogger<GetSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", acceptHeader: null, CancellationToken.None);

        // SecretJsonResult implements both IResult and IStatusCodeHttpResult
        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status200OK, status.StatusCode);
        Assert.Equal("W/\"AQID\"", context.Response.Headers.ETag.ToString());
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SecretJsonResult — exercise ExecuteAsync via handler pipeline
    // (SecretJsonResult is internal to Vault.RestApi; tested through GetSecretHandler.
    // JSON body content is covered by the full HTTP integration test
    // GetSecret_ReturnsOk_WithEtagAndBody in Vault.RestApi.Test.)
    // ─────────────────────────────────────────────────────────────────────────

    // Uses StreamResponseBodyFeature to wire a MemoryStream to BodyWriter so that
    // Utf8JsonWriter output is captured. DefaultHttpContext may pre-init BodyWriter
    // with Stream.Null; explicit feature assignment avoids that race.
    private static DefaultHttpContext MakeContext(out MemoryStream ms)
    {
        ms = new MemoryStream();
        var ctx = new DefaultHttpContext();
        ctx.Features.Set<IHttpResponseBodyFeature>(new StreamResponseBodyFeature(ms));
        return ctx;
    }

    [Fact]
    public async Task SecretJsonResult_ExecuteAsync_SetsStatusCode200AndJsonContentType()
    {
        var resp = MakeDisposableResponse("api-key", "tok3n", "W/\"AQID\"");
        var fakeService = new FakeSecretsService { GetResult = BusinessResult<SecretDisposableResponse>.Success(resp) };
        var handler = new GetSecretHandler(fakeService, NullLogger<GetSecretHandler>.Instance);
        var context = MakeContext(out _);

        var result = await handler.Handle(context, VaultName, "api-key", acceptHeader: null, CancellationToken.None);
        await result.ExecuteAsync(context);

        Assert.Equal(200, context.Response.StatusCode);
        Assert.StartsWith("application/json", context.Response.ContentType);
    }

    [Fact]
    public async Task SecretJsonResult_ExecuteAsync_DisposesResponseAfterWrite()
    {
        var resp = MakeDisposableResponse("api-key", "tok3n", "W/\"AQID\"");
        var fakeService = new FakeSecretsService { GetResult = BusinessResult<SecretDisposableResponse>.Success(resp) };
        var handler = new GetSecretHandler(fakeService, NullLogger<GetSecretHandler>.Instance);
        var context = MakeContext(out _);

        var result = await handler.Handle(context, VaultName, "api-key", acceptHeader: null, CancellationToken.None);
        await result.ExecuteAsync(context);

        // ExecuteAsync both consumed and disposed the response; ConsumeBytes now throws ObjectDisposedException.
        Assert.Throws<ObjectDisposedException>(() => resp.PlaintextValue.ConsumeBytes(_ => { }));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // ReadSecretQueryHandler — ownership transfer
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task ReadSecretQueryHandler_DoesNotConsumeBytes_LeavesOwnershipToCaller()
    {
        // The handler must NOT call ConsumeBytes — that is SecretJsonResult's job.
        var handler = new ReadSecretQueryHandler(
            new FakeReadSecretRepository(),
            new AuthorizationService(new IdentityContextService(new ActiveDirectoryService())),
            new FakeDecryptCryptoService("my-value"),
            new ConcurrencyService());

        var context = new RequestContext(
            CallerIdentity: "user@corp",
            CallerSid: "S-1-5-32-501",
            CallerGroupSids: ["S-1-5-32-501"],
            CorrelationId: "c1",
            RemoteIp: null,
            ApiVersion: "v1");

        var result = await handler.HandleAsync(new ReadSecretQuery("test-vault", "my-secret", context));

        Assert.True(result.IsSuccess);

        // First ConsumeBytes must succeed — handler did not consume the bytes.
        bool consumed = false;
        result.Value!.PlaintextValue.ConsumeBytes(_ => consumed = true);
        Assert.True(consumed);

        result.Value.Dispose();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Helpers
    // ─────────────────────────────────────────────────────────────────────────

    private static SecretDisposableResponse MakeDisposableResponse(
        string name, string plaintext, string etag,
        DateTime? createdAt = null, DateTime? lastUpdatedAt = null)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(plaintext);
        var buffer = new PinnedBuffer<byte>(bytes.Length);
        bytes.CopyTo(buffer.Span);
        return new SecretDisposableResponse(
            name,
            new SelfDestructSecret(buffer),
            createdAt ?? DateTime.UtcNow,
            lastUpdatedAt ?? DateTime.UtcNow,
            etag);
    }

    private sealed class FakeReadSecretRepository : Vault.Data.Interfaces.ISecretRepository
    {
        private static readonly Guid _vaultId = Guid.NewGuid();
        private static readonly Guid _bindingId = Guid.NewGuid();

        public Task<IReadOnlyList<Vault.Data.Models.SecretReadContext>> GetAllActiveReadContextsAsync(string vaultName, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public Task<Vault.Data.Models.SecretReadContext?> GetSecretReadContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default)
            => Task.FromResult<Vault.Data.Models.SecretReadContext?>(
                new Vault.Data.Models.SecretReadContext(
                    VaultId: _vaultId, VaultName: vaultName,
                    OwnerSid: "S-1-5-32-500", ContributorSid: "S-1-5-32-501",
                    Thumbprint: "THUMB", BindingId: _bindingId,
                    SecretId: Guid.NewGuid(), SecretName: secretName, ReaderSid: "S-1-5-32-502",
                    Ciphertext: [1, 2], Nonce: [3, 4], EncryptedDek: [5, 6], Version: [7, 8],
                    CreatedAt: DateTime.UtcNow, ModifiedAt: DateTime.UtcNow));

        public Task<Vault.Data.Models.SecretWriteContext?> GetSecretWriteContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<Vault.Data.Models.SecretMutateContext?> GetSecretMutateContextAsync(string vaultName, string secretName, bool findDeleted, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<Vault.Data.Models.SecretListProjection>> ListByVaultNameAsync(string vaultName, bool showDeleted, string? nameFilter, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<Vault.Data.Models.SecretWriteResult> CreateAndReturnAsync(Vault.Data.Models.Secret secret, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<Vault.Data.Models.SecretWriteResult> UpdateAndReturnAsync(Guid secretId, byte[] ciphertext, byte[] nonce, byte[] encryptedDek, string readerSid, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<Vault.Data.Models.SecretWriteResult> RestoreAndReturnAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task CreateAsync(Vault.Data.Models.Secret secret, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<Vault.Data.Models.Secret?> GetByVaultAndNameAsync(Guid vaultId, string secretName) => throw new NotSupportedException();
        public Task<Vault.Data.Models.Secret?> GetByIdAsync(Guid secretId) => throw new NotSupportedException();
        public Task<IReadOnlyList<Vault.Data.Models.Secret>> ListByVaultIdAsync(Guid vaultId) => throw new NotSupportedException();
        public Task<bool> ExistsByVaultAndNameAsync(Guid vaultId, string secretName) => throw new NotSupportedException();
        public Task SoftDeleteAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task UpdateAsync(Vault.Data.Models.Secret secret) => throw new NotSupportedException();
        public Task DeleteSoftDeletedByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task DeleteByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class FakeDecryptCryptoService(string plaintext) : Vault.Core.Contracts.ISecretCryptoService
    {
        public Task<Vault.Core.Models.EncryptedSecretMaterial> EncryptAsync(string p, string thumbprint, Guid bindingId, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<Vault.Common.Security.SelfDestructSecret> DecryptAsync(string thumbprint, Guid bindingId, byte[] encryptedDek, byte[] nonce, byte[] ciphertext, CancellationToken cancellationToken = default)
        {
            var bytes = System.Text.Encoding.UTF8.GetBytes(plaintext);
            var buffer = new Vault.Common.Security.PinnedBuffer<byte>(bytes.Length);
            bytes.CopyTo(buffer.Span);
            return Task.FromResult(new Vault.Common.Security.SelfDestructSecret(buffer));
        }
    }

    [Fact]
    public async Task UpdateSecretHandler_WhenIfMatchMissing_ReturnsBadRequest()
    {
        var handler = new UpdateSecretHandler(new FakeSecretsService(), NullLogger<UpdateSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", new UpdateSecretRequest { Value = "new" }, ifMatch: null, CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status400BadRequest, status.StatusCode);
    }

    [Fact]
    public async Task UpdateSecretHandler_WhenBothValueAndReaderGroupNull_ReturnsBadRequest()
    {
        var handler = new UpdateSecretHandler(new FakeSecretsService(), NullLogger<UpdateSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", new UpdateSecretRequest { Value = null, ReaderGroup = null }, ifMatch: "W/\"AQID\"", CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status400BadRequest, status.StatusCode);
    }

    [Fact]
    public async Task UpdateSecretHandler_OnSuccess_SetsETagHeaderAndReturnsOk()
    {
        var fakeService = new FakeSecretsService
        {
            UpdateResult = BusinessResult<UpdateSecretResponse>.Success(
                new UpdateSecretResponse("db-password", DateTime.UtcNow, "W/\"CQkJ\"")),
        };

        var handler = new UpdateSecretHandler(fakeService, NullLogger<UpdateSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", new UpdateSecretRequest { Value = "new-value" }, ifMatch: "W/\"AQID\"", CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status200OK, status.StatusCode);
        Assert.Equal("W/\"CQkJ\"", context.Response.Headers.ETag.ToString());
    }

    [Fact]
    public async Task UpdateSecretHandler_OnBusinessFailure_ReturnsMappedStatusCode()
    {
        var fakeService = new FakeSecretsService
        {
            UpdateResult = BusinessResult<UpdateSecretResponse>.Failure("concurrency.etag_mismatch", "Conflict", 409),
        };

        var handler = new UpdateSecretHandler(fakeService, NullLogger<UpdateSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", new UpdateSecretRequest { Value = "new-value" }, ifMatch: "W/\"stale\"", CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status409Conflict, status.StatusCode);
    }

    [Fact]
    public async Task DeleteSecretHandler_WhenIfMatchMissing_ReturnsBadRequest()
    {
        var handler = new DeleteSecretHandler(new FakeSecretsService(), NullLogger<DeleteSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", ifMatch: null, CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status400BadRequest, status.StatusCode);
    }

    [Fact]
    public async Task DeleteSecretHandler_OnSuccess_ReturnsNoContent()
    {
        var fakeService = new FakeSecretsService
        {
            DeleteResult = BusinessResult<bool>.Success(true),
        };

        var handler = new DeleteSecretHandler(fakeService, NullLogger<DeleteSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", ifMatch: "W/\"AQID\"", CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status204NoContent, status.StatusCode);
    }

    [Fact]
    public async Task DeleteSecretHandler_OnBusinessFailure_ReturnsMappedStatusCode()
    {
        var fakeService = new FakeSecretsService
        {
            DeleteResult = BusinessResult<bool>.Failure("secret.not_found", "Not found", 404),
        };

        var handler = new DeleteSecretHandler(fakeService, NullLogger<DeleteSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", ifMatch: "W/\"AQID\"", CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status404NotFound, status.StatusCode);
    }

    [Fact]
    public async Task RestoreSecretHandler_OnSuccess_ReturnsOk()
    {
        var fakeService = new FakeSecretsService
        {
            RestoreResult = BusinessResult<RestoreSecretResponse>.Success(
                new RestoreSecretResponse("db-password", DateTime.UtcNow)),
        };

        var handler = new RestoreSecretHandler(fakeService, NullLogger<RestoreSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status200OK, status.StatusCode);
    }

    [Fact]
    public async Task RestoreSecretHandler_OnBusinessFailure_ReturnsMappedStatusCode()
    {
        var fakeService = new FakeSecretsService
        {
            RestoreResult = BusinessResult<RestoreSecretResponse>.Failure("secret.not_found", "Not found", 404),
        };

        var handler = new RestoreSecretHandler(fakeService, NullLogger<RestoreSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status404NotFound, status.StatusCode);
    }

    [Fact]
    public async Task GetSecretHandler_WhenBusinessReturns401_ReturnsUnauthorized()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = BusinessResult<SecretDisposableResponse>.Failure("auth.windows_required", "Unauthorized", 401),
        };

        var handler = new GetSecretHandler(fakeService, NullLogger<GetSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", acceptHeader: null, CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status401Unauthorized, status.StatusCode);
    }

    [Fact]
    public async Task GetSecretHandler_WhenBusinessReturnsUnexpectedStatusCode_Returns500()
    {
        var fakeService = new FakeSecretsService
        {
            GetResult = BusinessResult<SecretDisposableResponse>.Failure("internal.error", "Unexpected error", 503),
        };

        var handler = new GetSecretHandler(fakeService, NullLogger<GetSecretHandler>.Instance);
        var context = new DefaultHttpContext();

        var result = await handler.Handle(context, VaultName, "db-password", acceptHeader: null, CancellationToken.None);

        var status = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        Assert.Equal(StatusCodes.Status500InternalServerError, status.StatusCode);
    }

    // Creates a fresh SecretDisposableResponse backed by a real PinnedBuffer.
    // Used by tests that supply a success GetResult to FakeSecretsService.
    private static BusinessResult<SecretDisposableResponse> MakeGetResult(string name, string plaintext, string etag)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(plaintext);
        var buffer = new PinnedBuffer<byte>(bytes.Length);
        bytes.CopyTo(buffer.Span);
        return BusinessResult<SecretDisposableResponse>.Success(
            new SecretDisposableResponse(name, new SelfDestructSecret(buffer), DateTime.UtcNow, DateTime.UtcNow, etag));
    }

    private sealed class FakeSecretsService : ISecretsService
    {
        public string? LastVaultName { get; private set; }

        public ListSecretsRequest? LastListRequest { get; private set; }

        public Vault.Core.Models.CreateSecretCommand? LastCreateCommand { get; private set; }

        public BusinessResult<ListSecretsResponse> ListResult { get; set; }
            = BusinessResult<ListSecretsResponse>.Success(new ListSecretsResponse([], 50, 0, 0));

        public BusinessResult<SecretDisposableResponse> GetResult { get; set; }
            = MakeGetResult("name", "value", "W/\"AQID\"");

        public BusinessResult<CreateSecretResponse> CreateResult { get; set; }
            = BusinessResult<CreateSecretResponse>.Success(new CreateSecretResponse("name", DateTime.UtcNow, DateTime.UtcNow, "W/\"AQID\""));

        public BusinessResult<UpdateSecretResponse> UpdateResult { get; set; }
            = BusinessResult<UpdateSecretResponse>.Success(new UpdateSecretResponse("name", DateTime.UtcNow, "W/\"AQID\""));

        public BusinessResult<bool> DeleteResult { get; set; }
            = BusinessResult<bool>.Success(true);

        public BusinessResult<RestoreSecretResponse> RestoreResult { get; set; }
            = BusinessResult<RestoreSecretResponse>.Success(new RestoreSecretResponse("name", DateTime.UtcNow));

        public Task<BusinessResult<ListSecretsResponse>> ListSecretsAsync(string vaultName, ListSecretsRequest request, RequestContext context, CancellationToken cancellationToken = default)
        {
            LastVaultName = vaultName;
            LastListRequest = request;
            return Task.FromResult(ListResult);
        }

        public Task<BusinessResult<SecretDisposableResponse>> GetSecretAsync(string vaultName, string name, RequestContext context, CancellationToken cancellationToken = default)
            => Task.FromResult(GetResult);

        public Task<BusinessResult<CreateSecretResponse>> CreateSecretAsync(string vaultName, Vault.Core.Models.CreateSecretCommand command, RequestContext context, CancellationToken cancellationToken = default)
        {
            LastCreateCommand = command;
            return Task.FromResult(CreateResult);
        }

        public Task<BusinessResult<UpdateSecretResponse>> UpdateSecretAsync(string vaultName, string name, Vault.Core.Models.UpdateSecretCommand command, string ifMatch, RequestContext context, CancellationToken cancellationToken = default)
            => Task.FromResult(UpdateResult);

        public Task<BusinessResult<bool>> DeleteSecretAsync(string vaultName, string name, string ifMatch, RequestContext context, CancellationToken cancellationToken = default)
            => Task.FromResult(DeleteResult);

        public Task<BusinessResult<RestoreSecretResponse>> RestoreSecretAsync(string vaultName, string name, RequestContext context, CancellationToken cancellationToken = default)
            => Task.FromResult(RestoreResult);

        private static BusinessResult<SecretDisposableResponse> MakeGetResult(string name, string plaintext, string etag)
        {
            var bytes = Encoding.UTF8.GetBytes(plaintext);
            var buffer = new PinnedBuffer<byte>(bytes.Length);
            bytes.CopyTo(buffer.Span);
            return BusinessResult<SecretDisposableResponse>.Success(
                new SecretDisposableResponse(name, new SelfDestructSecret(buffer), DateTime.UtcNow, DateTime.UtcNow, etag));
        }
    }
}
