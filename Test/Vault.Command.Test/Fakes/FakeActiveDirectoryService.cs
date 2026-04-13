// <copyright file="FakeActiveDirectoryService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Test double for <see cref="IActiveDirectoryService"/> that accepts or rejects SIDs by simple prefix.
/// A SID starting with "INVALID" is rejected; all others are normalised to upper-case.
/// </summary>
internal sealed class FakeActiveDirectoryService : IActiveDirectoryService
{
    public bool TryNormalizeSid(string sid, out string normalizedSid, out string? error)
    {
        if (string.IsNullOrWhiteSpace(sid) || sid.StartsWith("INVALID", StringComparison.OrdinalIgnoreCase))
        {
            normalizedSid = string.Empty;
            error = $"SID '{sid}' is not valid.";
            return false;
        }

        normalizedSid = sid.ToUpperInvariant();
        error = null;
        return true;
    }
}
