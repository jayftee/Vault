// <copyright file="VaultReference.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Client.Models;

/// <summary>
/// Represents one parsed vault URI reference.
/// </summary>
/// <param name="VaultName">Vault name.</param>
/// <param name="SecretName">Secret name.</param>
public readonly record struct VaultReference(string VaultName, string SecretName);
