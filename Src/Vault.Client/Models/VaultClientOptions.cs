// <copyright file="VaultClientOptions.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Client.Models;

/// <summary>
/// Options for Vault.Client services.
/// </summary>
public sealed class VaultClientOptions
{
    /// <summary>
    /// Gets or sets folder used when config file names are provided instead of full paths.
    /// </summary>
    public string ConfigDirectory { get; set; } = Path.Combine(AppContext.BaseDirectory, "config");

    /// <summary>
    /// Gets or sets the base URL for Vault.RestApi.
    /// </summary>
    public string RestApiBaseUrl { get; set; } = "https://localhost";

    /// <summary>
    /// Gets or sets retry attempt count for transient Vault.RestApi failures.
    /// </summary>
    public int RetryAttempts { get; set; } = 3;
}
