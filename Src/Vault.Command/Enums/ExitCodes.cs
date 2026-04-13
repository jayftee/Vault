// <copyright file="ExitCodes.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Enums;

/// <summary>
/// Standard process exit codes for Vault.Command.
/// </summary>
public enum ExitCodes
{
    /// <summary>
    /// Operation completed successfully.
    /// </summary>
    Success = 0,

    /// <summary>
    /// Operation failed due to an unexpected unhandled exception.
    /// </summary>
    UnexpectedError = 1,

    /// <summary>
    /// Operation failed due to invalid input, unsupported action, or validation error.
    /// </summary>
    ValidationError = 2,

    /// <summary>
    /// Operation failed because the specified vault was not found.
    /// </summary>
    NotFound = 3,

    /// <summary>
    /// Operation failed because the caller is not a member of the vault's owner group.
    /// </summary>
    AuthorizationError = 4,

    /// <summary>
    /// Operation was deliberately cancelled by the user at a confirmation prompt.
    /// </summary>
    Cancelled = 5,

    /// <summary>
    /// Operation failed because the specified vault already exists.
    /// </summary>
    Conflict = 6,
}
