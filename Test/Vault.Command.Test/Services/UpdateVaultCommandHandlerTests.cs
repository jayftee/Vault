// <copyright file="UpdateVaultCommandHandlerTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;

namespace Vault.Command.Test.Services;

public class UpdateVaultCommandHandlerTests
{
    [Fact]
    public void ActionName_IsUpdate()
    {
        var handler = CreateHandler();

        Assert.Equal("update", handler.ActionName);
    }

    [Fact]
    public async Task HandleAsync_WithWrongDtoType_ReturnsValidationError_WithoutCallingService()
    {
        var service = new FakeUpdateVaultService();
        var handler = CreateHandler(service);

        var result = await handler.HandleAsync(new CreateVaultDto("name", "usage", "S-1-5-32-544", "S-1-5-32-545"), CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
        Assert.False(service.WasCalled);
    }

    [Fact]
    public async Task HandleAsync_WithListVaultsDto_ReturnsValidationError()
    {
        var handler = CreateHandler();

        var result = await handler.HandleAsync(new ListVaultsDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task HandleAsync_WithUpdateVaultDto_DelegatesToService()
    {
        var service = new FakeUpdateVaultService(returnCode: (int)ExitCodes.Success);
        var handler = CreateHandler(service);
        var dto = new UpdateVaultDto("my-vault", "new usage", null);

        var result = await handler.HandleAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.True(service.WasCalled);
        Assert.Same(dto, service.LastDto);
    }

    [Fact]
    public async Task HandleAsync_ForwardsCancellationTokenToService()
    {
        var service = new FakeUpdateVaultService(returnCode: (int)ExitCodes.Success);
        var handler = CreateHandler(service);
        using var cts = new CancellationTokenSource();

        await handler.HandleAsync(new UpdateVaultDto("v", "u", null), cts.Token);

        Assert.Equal(cts.Token, service.LastCancellationToken);
    }

    [Fact]
    public async Task HandleAsync_WhenServiceReturnsError_PropagatesCode()
    {
        var service = new FakeUpdateVaultService(returnCode: (int)ExitCodes.NotFound);
        var handler = CreateHandler(service);

        var result = await handler.HandleAsync(new UpdateVaultDto("v", "u", null), CancellationToken.None);

        Assert.Equal((int)ExitCodes.NotFound, result);
    }

    private static UpdateVaultCommandHandler CreateHandler(FakeUpdateVaultService? service = null) =>
    new(service ?? new FakeUpdateVaultService());

    private sealed class FakeUpdateVaultService : IUpdateVaultService
    {
        private readonly int _returnCode;

        public FakeUpdateVaultService(int returnCode = (int)ExitCodes.Success)
        {
            _returnCode = returnCode;
        }

        public bool WasCalled { get; private set; }

        public UpdateVaultDto? LastDto { get; private set; }

        public CancellationToken LastCancellationToken { get; private set; }

        public Task<int> RunAsync(UpdateVaultDto dto, CancellationToken cancellationToken)
        {
            WasCalled = true;
            LastDto = dto;
            LastCancellationToken = cancellationToken;
            return Task.FromResult(_returnCode);
        }
    }
}
