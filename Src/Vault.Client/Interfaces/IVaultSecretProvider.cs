// <copyright file="IVaultSecretProvider.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Common.Security;

namespace Vault.Client.Interfaces;

/// <summary>
/// Fetches raw secret payloads from an external vault.
/// </summary>
public interface IVaultSecretProvider
{
    /// <summary>
    /// Fetches a vault secret and returns it wrapped in a SelfDestructSecret.
    /// </summary>
    /// <param name="vaultName">Vault name.</param>
    /// <param name="secretName">Secret name.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Secret payload wrapped in a SelfDestructSecret for single-consume semantics.</returns>
    Task<SelfDestructSecret> GetSecretAsync(string vaultName, string secretName, CancellationToken cancellationToken = default);
}
