// <copyright file="FakeSecretRepository.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Data.Interfaces;
using Vault.Data.Models;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// In-memory test double for <see cref="ISecretRepository"/>.
/// Only the methods used by Vault.Command services are implemented;
/// all others throw <see cref="NotImplementedException"/>.
/// </summary>
internal sealed class FakeSecretRepository : ISecretRepository
{
    private readonly List<Secret> _secrets = [];

    public FakeSecretRepository(IEnumerable<Secret>? seed = null)
    {
        if (seed is not null)
        {
            _secrets.AddRange(seed);
        }
    }

    public CancellationToken LastDeleteByVaultIdCancellationToken { get; private set; }

    public IReadOnlyList<Secret> Secrets => _secrets.AsReadOnly();

    public int DeleteSoftDeletedCallCount { get; private set; }

    public int DeleteByVaultIdCallCount { get; private set; }

    public CancellationToken LastDeleteSoftDeletedCancellationToken { get; private set; }

    /// <summary>Gets or sets the list returned by <see cref="GetAllActiveReadContextsAsync"/>.</summary>
    public IReadOnlyList<SecretReadContext> ActiveReadContextsReturnValue { get; set; } = [];

    public int GetAllActiveReadContextsCallCount { get; private set; }

    /// <summary>Gets or sets a value indicating whether <see cref="UpdateAndReturnIfVersionMatchesAsync"/> returns null (simulating a version mismatch).</summary>
    public bool UpdateIfVersionMatchesShouldReturnNull { get; set; }

    /// <summary>Gets the number of times <see cref="UpdateAndReturnIfVersionMatchesAsync"/> was called.</summary>
    public int UpdateIfVersionMatchesCallCount { get; private set; }

    public Task DeleteSoftDeletedByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        LastDeleteSoftDeletedCancellationToken = cancellationToken;
        _secrets.RemoveAll(s => s.VaultId == vaultId && s.IsDeleted);
        DeleteSoftDeletedCallCount++;
        return Task.CompletedTask;
    }

    public Task DeleteByVaultIdAsync(Guid vaultId, CancellationToken cancellationToken = default)
    {
        LastDeleteByVaultIdCancellationToken = cancellationToken;
        _secrets.RemoveAll(s => s.VaultId == vaultId);
        DeleteByVaultIdCallCount++;
        return Task.CompletedTask;
    }

    public Task CreateAsync(Secret secret, CancellationToken cancellationToken = default)
    {
        _secrets.Add(secret);
        return Task.CompletedTask;
    }

    public Task SoftDeleteAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default) => throw new NotImplementedException();

    public Task<IReadOnlyList<SecretReadContext>> GetAllActiveReadContextsAsync(string vaultName, CancellationToken cancellationToken = default)
    {
        GetAllActiveReadContextsCallCount++;
        return Task.FromResult(ActiveReadContextsReturnValue);
    }

    public Task<SecretWriteResult?> UpdateAndReturnIfVersionMatchesAsync(
        Guid secretId,
        byte[] expectedVersion,
        byte[] ciphertext,
        byte[] nonce,
        byte[] encryptedDek,
        string readerSid,
        string modifiedBy,
        DateTime modifiedAt,
        CancellationToken cancellationToken = default)
    {
        UpdateIfVersionMatchesCallCount++;

        if (UpdateIfVersionMatchesShouldReturnNull)
        {
            return Task.FromResult<SecretWriteResult?>(null);
        }

        return Task.FromResult<SecretWriteResult?>(new SecretWriteResult("secret", [0x01], DateTime.UtcNow, DateTime.UtcNow));
    }

    public Task<SecretReadContext?> GetSecretReadContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default) => throw new NotImplementedException();

    public Task<SecretWriteContext?> GetSecretWriteContextAsync(string vaultName, string secretName, CancellationToken cancellationToken = default) => throw new NotImplementedException();

    public Task<SecretMutateContext?> GetSecretMutateContextAsync(string vaultName, string secretName, bool findDeleted, CancellationToken cancellationToken = default) => throw new NotImplementedException();

    public Task<IReadOnlyList<SecretListProjection>> ListByVaultNameAsync(string vaultName, bool showDeleted, string? nameFilter, CancellationToken cancellationToken = default) => throw new NotImplementedException();

    public Task<SecretWriteResult> CreateAndReturnAsync(Secret secret, CancellationToken cancellationToken = default) => throw new NotImplementedException();

    public Task<SecretWriteResult> UpdateAndReturnAsync(Guid secretId, byte[] ciphertext, byte[] nonce, byte[] encryptedDek, string readerSid, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default) => throw new NotImplementedException();

    public Task<SecretWriteResult> RestoreAndReturnAsync(Guid secretId, string modifiedBy, DateTime modifiedAt, CancellationToken cancellationToken = default) => throw new NotImplementedException();
}
