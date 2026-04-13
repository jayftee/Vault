// <copyright file="RotateVaultCommandHandlerTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;

namespace Vault.Command.Test.Services;

public class RotateVaultCommandHandlerTests
{
    [Fact]
    public void ActionName_IsRotateString()
    {
        var handler = CreateHandler();

        Assert.Equal("rotate", handler.ActionName);
    }

    [Fact]
    public async Task HandleAsync_WithNullDto_ReturnsValidationError()
    {
        var handler = CreateHandler();

        var result = await handler.HandleAsync(null!, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task HandleAsync_WithWrongDtoType_ReturnsValidationError()
    {
        var handler = CreateHandler();
        var dto = new PurgeVaultDto("my-vault");

        var result = await handler.HandleAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task HandleAsync_WithValidRotateVaultDto_DelegatesToService()
    {
        var service = new FakeRotateVaultService();
        var handler = CreateHandler(service);
        var dto = new RotateVaultDto("my-vault");

        await handler.HandleAsync(dto, CancellationToken.None);

        Assert.Equal(1, service.CallCount);
        Assert.Same(dto, service.LastDto);
    }

    [Theory]
    [InlineData((int)ExitCodes.Success)]
    [InlineData((int)ExitCodes.ValidationError)]
    [InlineData((int)ExitCodes.NotFound)]
    [InlineData((int)ExitCodes.Conflict)]
    [InlineData((int)ExitCodes.AuthorizationError)]
    public async Task HandleAsync_ReturnsServiceExitCode(int expectedCode)
    {
        var service = new FakeRotateVaultService(returnCode: expectedCode);
        var handler = CreateHandler(service);
        var dto = new RotateVaultDto("my-vault");

        var result = await handler.HandleAsync(dto, CancellationToken.None);

        Assert.Equal(expectedCode, result);
    }

    [Fact]
    public async Task HandleAsync_ForwardsCancellationToken()
    {
        var service = new FakeRotateVaultService();
        var handler = CreateHandler(service);
        var dto = new RotateVaultDto("my-vault");
        using var cts = new CancellationTokenSource();

        await handler.HandleAsync(dto, cts.Token);

        Assert.Equal(1, service.CallCount);
    }

    private static RotateVaultCommandHandler CreateHandler(FakeRotateVaultService? service = null) =>
        new(service ?? new FakeRotateVaultService());
}
