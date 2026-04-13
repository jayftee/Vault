// <copyright file="TestbenchVaultCommandHandlerTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;

namespace Vault.Command.Test.Services;

public class TestbenchVaultCommandHandlerTests
{
    [Fact]
    public void ActionName_IsTestbenchString()
    {
        var handler = CreateHandler();

        Assert.Equal("testbench", handler.ActionName);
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
        var dto = new CreateVaultDto("my-vault", "usage", "S-1-5-32-544", "S-1-5-32-545");

        var result = await handler.HandleAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task HandleAsync_WithValidTestbenchVaultDto_DelegatesToService()
    {
        var service = new FakeTestbenchVaultService();
        var handler = CreateHandler(service);
        var dto = ValidDto();

        await handler.HandleAsync(dto, CancellationToken.None);

        Assert.Equal(1, service.CallCount);
        Assert.Same(dto, service.LastDto);
    }

    [Theory]
    [InlineData((int)ExitCodes.Success)]
    [InlineData((int)ExitCodes.ValidationError)]
    [InlineData((int)ExitCodes.NotFound)]
    public async Task HandleAsync_ReturnsServiceExitCode(int expectedCode)
    {
        var service = new FakeTestbenchVaultService(returnCode: expectedCode);
        var handler = CreateHandler(service);
        var dto = ValidDto();

        var result = await handler.HandleAsync(dto, CancellationToken.None);

        Assert.Equal(expectedCode, result);
    }

    private static TestbenchVaultCommandHandler CreateHandler(FakeTestbenchVaultService? service = null) =>
    new(service ?? new FakeTestbenchVaultService());

    private static TestbenchVaultDto ValidDto() =>
        new("bench-vault", "S-1-5-32-544", "S-1-5-32-545", "S-1-5-32-546");
}
