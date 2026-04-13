// <copyright file="FakeRotateVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;
using Vault.Command.Services;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Configurable test double for <see cref="IRotateVaultService"/>.
/// </summary>
internal sealed class FakeRotateVaultService : IRotateVaultService
{
    private readonly int _returnCode;

    public FakeRotateVaultService(int returnCode = 0) => _returnCode = returnCode;

    public int CallCount { get; private set; }

    public RotateVaultDto? LastDto { get; private set; }

    public Task<int> RunAsync(RotateVaultDto dto, CancellationToken cancellationToken)
    {
        CallCount++;
        LastDto = dto;
        return Task.FromResult(_returnCode);
    }
}
