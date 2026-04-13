// <copyright file="FakeVaultKeyRepository.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Data.Interfaces;
using Vault.Data.Models;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// In-memory test double for <see cref="IVaultKeyRepository"/>.
/// </summary>
internal sealed class FakeVaultKeyRepository : IVaultKeyRepository
{
    private readonly List<VaultKey> _keys = [];

    public FakeVaultKeyRepository(IEnumerable<VaultKey>? seed = null)
    {
        if (seed is not null)
        {
            _keys.AddRange(seed);
        }
    }

    public CancellationToken LastDeleteByVaultIdCancellationToken { get; private set; }

    public IReadOnlyList<VaultKey> Keys => _keys.AsReadOnly();

    public CancellationToken LastCreateCancellationToken { get; private set; }

    public CancellationToken LastDeleteInactiveCancellationToken { get; private set; }

    public CancellationToken LastGetActiveCancellationToken { get; private set; }

    public Guid LastGetActiveVaultId { get; private set; }

    public CancellationToken LastActivateCancellationToken { get; private set; }

    public Guid LastActivateVaultKeyId { get; private set; }

    public CancellationToken LastDeactivateCancellationToken { get; private set; }

    public Guid LastDeactivateVaultKeyId { get; private set; }

    public Task<VaultKey?> GetActiveKeyAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        LastGetActiveVaultId = vaultId;
        LastGetActiveCancellationToken = cancellationToken;

        var key = _keys
            .Where(k => k.VaultId == vaultId && k.IsActive)
            .OrderByDescending(k => k.KeyVersion)
            .FirstOrDefault();

        return Task.FromResult<VaultKey?>(key);
    }

    public Task CreateAsync(VaultKey key, CancellationToken cancellationToken = default)
    {
        LastCreateCancellationToken = cancellationToken;
        _keys.Add(key);
        return Task.CompletedTask;
    }

    public Task ActivateKeyAsync(Guid vaultKeyId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
    {
        LastActivateVaultKeyId = vaultKeyId;
        LastActivateCancellationToken = cancellationToken;

        var index = _keys.FindIndex(k => k.VaultKeyId == vaultKeyId);
        if (index >= 0)
        {
            var key = _keys[index];
            _keys[index] = key with
            {
                IsActive = true,
                ModifiedBy = modifiedBy,
                ModifiedAt = modifiedAt,
            };
        }

        return Task.CompletedTask;
    }

    public Task DeactivateKeyAsync(Guid vaultKeyId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default)
    {
        LastDeactivateVaultKeyId = vaultKeyId;
        LastDeactivateCancellationToken = cancellationToken;

        var index = _keys.FindIndex(k => k.VaultKeyId == vaultKeyId);
        if (index >= 0)
        {
            var key = _keys[index];
            _keys[index] = key with
            {
                IsActive = false,
                ModifiedBy = modifiedBy,
                ModifiedAt = modifiedAt,
            };
        }

        return Task.CompletedTask;
    }

    public Task DeleteInactiveByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        LastDeleteInactiveCancellationToken = cancellationToken;
        _keys.RemoveAll(k => k.VaultId == vaultId && !k.IsActive);
        return Task.CompletedTask;
    }

    public Task DeleteByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        LastDeleteByVaultIdCancellationToken = cancellationToken;
        _keys.RemoveAll(k => k.VaultId == vaultId);
        return Task.CompletedTask;
    }
}
