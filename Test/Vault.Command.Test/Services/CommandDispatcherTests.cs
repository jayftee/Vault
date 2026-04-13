// <copyright file="CommandDispatcherTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;

namespace Vault.Command.Test.Services;

public class CommandDispatcherTests
{
    [Fact]
    public async Task DispatchAsync_WithNullDto_ReturnsValidationError()
    {
        var dispatcher = new CommandDispatcher([new FakeVaultCommandHandler("create")]);

        var result = await dispatcher.DispatchAsync(null!, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task DispatchAsync_WithNoMatchingHandler_ReturnsValidationError()
    {
        var handler = new FakeVaultCommandHandler("create");
        var dispatcher = new CommandDispatcher([handler]);
        var dto = new ListVaultsDto();

        var result = await dispatcher.DispatchAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
        Assert.Equal(0, handler.HandleCallCount);
    }

    [Fact]
    public async Task DispatchAsync_WithMatchingHandler_InvokesHandlerAndReturnsResult()
    {
        var handler = new FakeVaultCommandHandler("create", returnCode: (int)ExitCodes.Success);
        var dispatcher = new CommandDispatcher([handler]);
        var dto = new CreateVaultDto("vault", "usage", "S-1-5-32-544", "S-1-5-32-545");

        var result = await dispatcher.DispatchAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(1, handler.HandleCallCount);
    }

    [Fact]
    public async Task DispatchAsync_LookupIsCaseInsensitive()
    {
        var handler = new FakeVaultCommandHandler("CREATE");
        var dispatcher = new CommandDispatcher([handler]);
        var dto = new CreateVaultDto("vault", "usage", "S-1-5-32-544", "S-1-5-32-545");

        var result = await dispatcher.DispatchAsync(dto, CancellationToken.None);

        // "create" dto action matches "CREATE" handler name
        Assert.Equal((int)ExitCodes.Success, result);
        Assert.Equal(1, handler.HandleCallCount);
    }

    [Fact]
    public async Task DispatchAsync_WithMultipleHandlers_RoutesToCorrectOne()
    {
        var createHandler = new FakeVaultCommandHandler("create", returnCode: 10);
        var listHandler = new FakeVaultCommandHandler("list", returnCode: 20);
        var dispatcher = new CommandDispatcher([createHandler, listHandler]);
        var dto = new ListVaultsDto();

        var result = await dispatcher.DispatchAsync(dto, CancellationToken.None);

        Assert.Equal(20, result);
        Assert.Equal(0, createHandler.HandleCallCount);
        Assert.Equal(1, listHandler.HandleCallCount);
    }

    [Fact]
    public void Constructor_WithNoHandlers_InitializesSuccessfully()
    {
        // An empty handler set is valid — dispatch will return ValidationError for any action
        var dispatcher = new CommandDispatcher([]);

        Assert.NotNull(dispatcher);
    }

    [Fact]
    public void Constructor_WithDuplicateActionNames_ThrowsInvalidOperationException()
    {
        var handlers = new[]
        {
            new FakeVaultCommandHandler("create"),
            new FakeVaultCommandHandler("CREATE"), // same name, different case
        };

        var ex = Assert.Throws<InvalidOperationException>(() => new CommandDispatcher(handlers));

        Assert.Contains("create", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Constructor_WithDistinctActionNames_DoesNotThrow()
    {
        var handlers = new[]
        {
            new FakeVaultCommandHandler("create"),
            new FakeVaultCommandHandler("delete"),
        };

        // Should not throw
        var dispatcher = new CommandDispatcher(handlers);
        Assert.NotNull(dispatcher);
    }
}
