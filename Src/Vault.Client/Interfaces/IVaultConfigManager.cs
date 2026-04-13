// <copyright file="IVaultConfigManager.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Client.Interfaces;

/// <summary>
/// Provides singleton access to loaded vault-aware configuration templates.
/// </summary>
public interface IVaultConfigManager
{
    /// <summary>
    /// Gets a singleton configuration instance for a template file.
    /// </summary>
    /// <param name="configNameOrPath">Template file name or absolute path.</param>
    /// <returns>A singleton configuration wrapper for the requested template.</returns>
    IVaultConfig GetConfig(string configNameOrPath);

    /// <summary>
    /// Clears cached singleton configuration instances.
    /// </summary>
    /// <param name="configNameOrPath">Optional template file filter.</param>
    void ClearConfigCache(string? configNameOrPath = null);
}
