// <copyright file="FakeTestbenchVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Models;
using Vault.Command.Services;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Configurable test double for <see cref="ITestbenchVaultService"/>.
/// </summary>
internal sealed class FakeTestbenchVaultService : ITestbenchVaultService
{
    private readonly int _returnCode;

    public FakeTestbenchVaultService(int returnCode = 0) => _returnCode = returnCode;

    public int CallCount { get; private set; }

    public TestbenchVaultDto? LastDto { get; private set; }

    public Task<int> RunAsync(TestbenchVaultDto dto, CancellationToken cancellationToken)
    {
        CallCount++;
        LastDto = dto;
        return Task.FromResult(_returnCode);
    }
}
