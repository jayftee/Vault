// <copyright file="CreateSecretRequest.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.RestApi.Dto;

/// <summary>
/// Represents the body for creating a secret.
/// </summary>
public sealed class CreateSecretRequest
{
    /// <summary>
    /// Gets or sets the secret name.
    /// </summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the secret plaintext value.
    /// </summary>
    public string Value { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the optional reader group.
    /// </summary>
    public string? ReaderGroup { get; set; }
}
