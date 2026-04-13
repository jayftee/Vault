// <copyright file="FakeVaultCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;
using Vault.Command.Services;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Configurable test double for <see cref="IVaultCommandHandler"/>.
/// </summary>
internal sealed class FakeVaultCommandHandler : IVaultCommandHandler
{
    private readonly int _returnCode;

    public FakeVaultCommandHandler(string actionName, int returnCode = 0)
    {
        ActionName = actionName;
        _returnCode = returnCode;
    }

    public string ActionName { get; }

    public int HandleCallCount { get; private set; }

    public Task<int> HandleAsync(IVaultDto dto, CancellationToken cancellationToken)
    {
        HandleCallCount++;
        return Task.FromResult(_returnCode);
    }
}
