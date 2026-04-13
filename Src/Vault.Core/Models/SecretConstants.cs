// <copyright file="SecretConstants.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text.RegularExpressions;

namespace Vault.Core.Models;

/// <summary>
/// Shared validation constants for secret names and values.
/// Referenced by both the business layer and the REST API handlers so that
/// a single change propagates everywhere.
/// </summary>
public static class SecretConstants
{
    /// <summary>Maximum allowed byte length for a secret value (128 KiB).</summary>
    public const int MaxSecretValueLength = 128 * 1024;

    /// <summary>
    /// Azure Key Vault naming rules: 1–127 chars, [a-zA-Z0-9-], must start with a letter or digit.
    /// Mirrored from the DB column constraint (NVARCHAR(127)).
    /// </summary>
    public static readonly Regex SecretNameRegex =
        new(@"^[a-zA-Z0-9][a-zA-Z0-9-]*$", RegexOptions.Compiled);
}
