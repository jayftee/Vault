// <copyright file="UpdateSecretRequest.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.RestApi.Dto;

/// <summary>
/// Represents the body for updating a secret.
/// </summary>
public sealed class UpdateSecretRequest
{
    /// <summary>
    /// Gets or sets the optional new plaintext value.
    /// </summary>
    public string? Value { get; set; }

    /// <summary>
    /// Gets or sets the optional new reader group.
    /// </summary>
    public string? ReaderGroup { get; set; }
}
