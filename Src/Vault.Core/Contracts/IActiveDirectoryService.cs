// <copyright file="IActiveDirectoryService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Core.Contracts;

/// <summary>
/// Provides Active Directory related services.
/// </summary>
public interface IActiveDirectoryService
{
    /// <summary>
    /// Validates and normalizes an SID string.
    /// </summary>
    /// <param name="sid">SID input.</param>
    /// <param name="normalizedSid">Normalized SID output.</param>
    /// <param name="error">Validation error, when invalid.</param>
    /// <returns>True when valid; otherwise false.</returns>
    bool TryNormalizeSid(string sid, out string normalizedSid, out string? error);
}
