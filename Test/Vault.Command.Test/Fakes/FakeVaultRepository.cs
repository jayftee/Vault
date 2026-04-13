// <copyright file="FakeVaultRepository.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Data.Interfaces;
using Vault.Data.Models;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// In-memory test double for <see cref="IVaultRepository"/>.
/// </summary>
internal sealed class FakeVaultRepository : IVaultRepository
{
    private readonly List<Vault.Data.Models.Vault> _vaults = [];

    public FakeVaultRepository(IEnumerable<Vault.Data.Models.Vault>? seed = null)
    {
        if (seed is not null)
        {
            _vaults.AddRange(seed);
        }
    }

    public IReadOnlyList<Vault.Data.Models.Vault> Vaults => _vaults.AsReadOnly();

    public CancellationToken LastCreateCancellationToken { get; private set; }

    public CancellationToken LastGetByNameCancellationToken { get; private set; }

    public CancellationToken LastListCancellationToken { get; private set; }

    public CancellationToken LastUpdateCancellationToken { get; private set; }

    public CancellationToken LastDeleteByIdCancellationToken { get; private set; }

    public Task CreateAsync(Vault.Data.Models.Vault vault, CancellationToken cancellationToken = default)
    {
        LastCreateCancellationToken = cancellationToken;
        _vaults.Add(vault);
        return Task.CompletedTask;
    }

    public Task<Vault.Data.Models.Vault?> GetByNameAsync(string vaultName, CancellationToken cancellationToken = default)
    {
        LastGetByNameCancellationToken = cancellationToken;
        return Task.FromResult(_vaults.FirstOrDefault(v =>
            string.Equals(v.VaultName, vaultName, StringComparison.OrdinalIgnoreCase)));
    }

    public Task<IReadOnlyList<Vault.Data.Models.Vault>> ListAsync(CancellationToken cancellationToken = default)
    {
        LastListCancellationToken = cancellationToken;
        return Task.FromResult<IReadOnlyList<Vault.Data.Models.Vault>>(_vaults.AsReadOnly());
    }

    public Task UpdateAsync(Vault.Data.Models.Vault vault, CancellationToken cancellationToken = default)
    {
        LastUpdateCancellationToken = cancellationToken;
        var index = _vaults.FindIndex(v => v.VaultId == vault.VaultId);
        if (index >= 0)
        {
            _vaults[index] = vault;
        }

        return Task.CompletedTask;
    }

    public Task DeleteByIdAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        LastDeleteByIdCancellationToken = cancellationToken;
        _vaults.RemoveAll(v => v.VaultId == vaultId);
        return Task.CompletedTask;
    }
}
