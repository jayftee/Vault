// <copyright file="FakeDeleteVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;
using Vault.Command.Services;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Configurable test double for <see cref="IDeleteVaultService"/>.
/// </summary>
internal sealed class FakeDeleteVaultService : IDeleteVaultService
{
    private readonly int _returnCode;

    public FakeDeleteVaultService(int returnCode = 0) => _returnCode = returnCode;

    public int CallCount { get; private set; }

    public DeleteVaultDto? LastDto { get; private set; }

    public Task<int> RunAsync(DeleteVaultDto dto, CancellationToken cancellationToken)
    {
        CallCount++;
        LastDto = dto;
        return Task.FromResult(_returnCode);
    }
}
