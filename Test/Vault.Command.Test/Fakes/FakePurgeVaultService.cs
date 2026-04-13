// <copyright file="FakePurgeVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;
using Vault.Command.Services;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Configurable test double for <see cref="IPurgeVaultService"/>.
/// </summary>
internal sealed class FakePurgeVaultService : IPurgeVaultService
{
    private readonly int _returnCode;

    public FakePurgeVaultService(int returnCode = 0) => _returnCode = returnCode;

    public int CallCount { get; private set; }

    public PurgeVaultDto? LastDto { get; private set; }

    public Task<int> RunAsync(PurgeVaultDto dto, CancellationToken cancellationToken)
    {
        CallCount++;
        LastDto = dto;
        return Task.FromResult(_returnCode);
    }
}
