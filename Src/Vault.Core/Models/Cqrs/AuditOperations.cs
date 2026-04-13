// <copyright file="AuditOperations.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Core.Models.Cqrs;

/// <summary>
/// Canonical operation name constants used in audit entries and telemetry.
/// Both <see cref="Vault.Core.Services.Cqrs.AuditPipelineBehavior{TMessage,TResult}"/>
/// and the message records in <see cref="SecretMessages"/> reference these constants,
/// so a rename is caught at compile time instead of silently breaking the telemetry switch.
/// </summary>
public static class AuditOperations
{
    /// <summary>Read a single secret.</summary>
    public const string ReadSecret = "ReadSecret";

    /// <summary>List secrets in a vault.</summary>
    public const string ListSecrets = "ListSecrets";

    /// <summary>Create a new secret.</summary>
    public const string CreateSecret = "CreateSecret";

    /// <summary>Update an existing secret.</summary>
    public const string UpdateSecret = "UpdateSecret";

    /// <summary>Soft-delete a secret.</summary>
    public const string DeleteSecret = "DeleteSecret";

    /// <summary>Restore a soft-deleted secret.</summary>
    public const string RestoreSecret = "RestoreSecret";

    /// <summary>Rotate vault encryption key material.</summary>
    public const string RotateVault = "vault.rotate";
}
