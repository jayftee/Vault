// <copyright file="ValidityDto.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Models;

/// <summary>
/// List certificate validity DTO.
/// </summary>
public sealed record ValidityDto() : IVaultDto
{
    /// <inheritdoc/>
    public string Action => "validity";
}
