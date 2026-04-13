// <copyright file="SecretsApplicationServiceTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text;

using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Core.Services;
using Vault.Common.Security;

namespace Vault.Core.Test;

public class SecretsApplicationServiceTests
{
    private const string VaultName = "my-vault123";

    [Fact]
    public async Task ListSecretsAsync_DispatchesListQuery()
    {
        var commandBus = new FakeCommandBus();
        var queryBus = new FakeQueryBus();
        var service = new SecretsApplicationService(commandBus, queryBus);
        var context = CreateContext();

        var result = await service.ListSecretsAsync(VaultName, new ListSecretsRequest(10, 2, "db", false), context);

        Assert.True(result.IsSuccess);
        Assert.IsType<ListSecretsQuery>(queryBus.LastMessage);
    }

    [Fact]
    public async Task CreateSecretAsync_DispatchesCreateCommand()
    {
        var commandBus = new FakeCommandBus();
        var queryBus = new FakeQueryBus();
        var service = new SecretsApplicationService(commandBus, queryBus);

        var result = await service.CreateSecretAsync(VaultName, new Vault.Core.Models.CreateSecretCommand("name", "value", "Readers"), CreateContext());

        Assert.True(result.IsSuccess);
        Assert.IsType<Vault.Core.Models.Cqrs.CreateSecretCommand>(commandBus.LastMessage);
    }

    [Fact]
    public async Task DeleteSecretAsync_DispatchesSoftDeleteCommand()
    {
        var commandBus = new FakeCommandBus();
        var queryBus = new FakeQueryBus();
        var service = new SecretsApplicationService(commandBus, queryBus);

        var result = await service.DeleteSecretAsync(VaultName, "db-password", "W/\"AQID\"", CreateContext());

        Assert.True(result.IsSuccess);
        Assert.IsType<SoftDeleteSecretCommand>(commandBus.LastMessage);
    }

    [Fact]
    public async Task GetSecretAsync_DispatchesReadSecretQuery()
    {
        var commandBus = new FakeCommandBus();
        var queryBus = new FakeQueryBus();
        var service = new SecretsApplicationService(commandBus, queryBus);

        var result = await service.GetSecretAsync(VaultName, "db-password", CreateContext());

        Assert.True(result.IsSuccess);
        Assert.IsType<ReadSecretQuery>(queryBus.LastMessage);
        result.Value?.Dispose(); // dispose the SecretDisposableResponse
    }

    [Fact]
    public async Task UpdateSecretAsync_DispatchesUpdateCommand()
    {
        var commandBus = new FakeCommandBus();
        var queryBus = new FakeQueryBus();
        var service = new SecretsApplicationService(commandBus, queryBus);

        var result = await service.UpdateSecretAsync(VaultName, "db-password", new Vault.Core.Models.UpdateSecretCommand("new-value", null), "W/\"AQID\"", CreateContext());

        Assert.True(result.IsSuccess);
        Assert.IsType<Vault.Core.Models.Cqrs.UpdateSecretCommand>(commandBus.LastMessage);
    }

    [Fact]
    public async Task RestoreSecretAsync_DispatchesRestoreCommand()
    {
        var commandBus = new FakeCommandBus();
        var queryBus = new FakeQueryBus();
        var service = new SecretsApplicationService(commandBus, queryBus);

        var result = await service.RestoreSecretAsync(VaultName, "db-password", CreateContext());

        Assert.True(result.IsSuccess);
        Assert.IsType<RestoreSecretCommand>(commandBus.LastMessage);
    }

    [Fact]
    public async Task ListSecretsAsync_WhenVaultNameTooShort_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.ListSecretsAsync("ab", new ListSecretsRequest(10, 0, null, false), CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("vault.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task ListSecretsAsync_WhenVaultNameHasConsecutiveHyphens_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.ListSecretsAsync("vault--a", new ListSecretsRequest(10, 0, null, false), CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("vault.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task ListSecretsAsync_WhenVaultNameStartsWithHyphen_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.ListSecretsAsync("-vault-a", new ListSecretsRequest(10, 0, null, false), CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("vault.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task ListSecretsAsync_WhenVaultNameTooLong_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.ListSecretsAsync("vault-name-that-is-way-too-long", new ListSecretsRequest(10, 0, null, false), CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("vault.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task ListSecretsAsync_WhenVaultNameEndsWithHyphen_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.ListSecretsAsync("vault-a-", new ListSecretsRequest(10, 0, null, false), CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("vault.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SA-004 — Secret name validation in business service
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task GetSecretAsync_WhenSecretNameTooLong_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.GetSecretAsync(VaultName, new string('a', 128), CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task GetSecretAsync_WhenSecretNameHasInvalidChars_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.GetSecretAsync(VaultName, "my secret!", CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task CreateSecretAsync_WhenSecretNameTooLong_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.CreateSecretAsync(
            VaultName,
            new Vault.Core.Models.CreateSecretCommand(new string('a', 128), "value", null),
            CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task UpdateSecretAsync_WhenSecretNameTooLong_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.UpdateSecretAsync(
            VaultName,
            new string('a', 128),
            new Vault.Core.Models.UpdateSecretCommand("new-value", null),
            "W/\"AQID\"",
            CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task DeleteSecretAsync_WhenSecretNameTooLong_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.DeleteSecretAsync(VaultName, new string('a', 128), "W/\"AQID\"", CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task RestoreSecretAsync_WhenSecretNameTooLong_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.RestoreSecretAsync(VaultName, new string('a', 128), CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.invalid_name", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task CreateSecretAsync_WhenSecretNameValid127Chars_Succeeds()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.CreateSecretAsync(
            VaultName,
            new Vault.Core.Models.CreateSecretCommand(new string('a', 127), "value", null),
            CreateContext());

        Assert.True(result.IsSuccess);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SA-005 / ATK-004 — Secret value size cap (defence-in-depth)
    // ─────────────────────────────────────────────────────────────────────────

    [Fact]
    public async Task CreateSecretAsync_WhenValueExceedsMaxLength_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.CreateSecretAsync(
            VaultName,
            new Vault.Core.Models.CreateSecretCommand("db-password", new string('x', 128 * 1024 + 1), null),
            CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.value_too_large", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    [Fact]
    public async Task UpdateSecretAsync_WhenValueExceedsMaxLength_ReturnsValidationError()
    {
        var service = new SecretsApplicationService(new FakeCommandBus(), new FakeQueryBus());

        var result = await service.UpdateSecretAsync(
            VaultName,
            "db-password",
            new Vault.Core.Models.UpdateSecretCommand(new string('x', 128 * 1024 + 1), null),
            "W/\"AQID\"",
            CreateContext());

        Assert.False(result.IsSuccess);
        Assert.Equal("secret.value_too_large", result.ErrorInfo?.Code);
        Assert.Equal(400, result.StatusCode);
    }

    private static RequestContext CreateContext()
        => new("user@contoso.local", "S-1-5-32-999", [], "corr-service", "127.0.0.1", "v1");

    private sealed class FakeCommandBus : ICommandBus
    {
        public object? LastMessage { get; private set; }

        public Task<TResult> DispatchAsync<TCommand, TResult>(TCommand command, CancellationToken cancellationToken = default)
        {
            LastMessage = command;

            if (typeof(TResult) == typeof(BusinessResult<CreateSecretResponse>))
            {
                return Task.FromResult((TResult)(object)BusinessResult<CreateSecretResponse>.Success(
                    new CreateSecretResponse("name", DateTime.UtcNow, DateTime.UtcNow, "W/\"AQID\"")));
            }

            if (typeof(TResult) == typeof(BusinessResult<UpdateSecretResponse>))
            {
                return Task.FromResult((TResult)(object)BusinessResult<UpdateSecretResponse>.Success(
                    new UpdateSecretResponse("name", DateTime.UtcNow, "W/\"AQID\"")));
            }

            if (typeof(TResult) == typeof(BusinessResult<RestoreSecretResponse>))
            {
                return Task.FromResult((TResult)(object)BusinessResult<RestoreSecretResponse>.Success(
                    new RestoreSecretResponse("name", DateTime.UtcNow)));
            }

            if (typeof(TResult) == typeof(BusinessResult<bool>))
            {
                return Task.FromResult((TResult)(object)BusinessResult<bool>.Success(true));
            }

            throw new NotSupportedException();
        }
    }

    private sealed class FakeQueryBus : IQueryBus
    {
        public object? LastMessage { get; private set; }

        public Task<TResult> DispatchAsync<TQuery, TResult>(TQuery query, CancellationToken cancellationToken = default)
        {
            LastMessage = query;

            if (typeof(TResult) == typeof(BusinessResult<ListSecretsResponse>))
            {
                return Task.FromResult((TResult)(object)BusinessResult<ListSecretsResponse>.Success(
                    new ListSecretsResponse([], 10, 0, 0)));
            }

            if (typeof(TResult) == typeof(BusinessResult<SecretDisposableResponse>))
            {
                var bytes = Encoding.UTF8.GetBytes("value");
                var buffer = new PinnedBuffer<byte>(bytes.Length);
                bytes.CopyTo(buffer.Span);
                return Task.FromResult((TResult)(object)BusinessResult<SecretDisposableResponse>.Success(
                    new SecretDisposableResponse("name", new SelfDestructSecret(buffer), DateTime.UtcNow, DateTime.UtcNow, "W/\"AQID\"")));
            }

            throw new NotSupportedException();
        }
    }
}
