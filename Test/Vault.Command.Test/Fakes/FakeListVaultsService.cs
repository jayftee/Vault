// <copyright file="FakeListVaultsService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;
using Vault.Command.Services;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Configurable test double for <see cref="IListVaultsService"/>.
/// </summary>
internal sealed class FakeListVaultsService : IListVaultsService
{
    private readonly int _returnCode;

    public FakeListVaultsService(int returnCode = 0) => _returnCode = returnCode;

    public int CallCount { get; private set; }

    public ListVaultsDto? LastDto { get; private set; }

    public Task<int> RunAsync(ListVaultsDto dto, CancellationToken cancellationToken)
    {
        CallCount++;
        LastDto = dto;
        return Task.FromResult(_returnCode);
    }
}
