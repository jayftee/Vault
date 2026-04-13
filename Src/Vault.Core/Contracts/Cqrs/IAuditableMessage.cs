namespace Vault.Core.Contracts.Cqrs;

/// <summary>
/// Exposes audit metadata for CQRS messages.
/// </summary>
public interface IAuditableMessage : IRequestContextCarrier
{
    /// <summary>
    /// Gets the audit operation name.
    /// </summary>
    string Operation { get; }

    /// <summary>
    /// Gets the human-readable vault name recorded in the audit log.
    /// Vault names are immutable, so this is a stable, readable audit key.
    /// </summary>
    string VaultName { get; }

    /// <summary>
    /// Gets the optional secret name.
    /// </summary>
    string? SecretName { get; }
}
