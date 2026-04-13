using Vault.Core.Contracts.Cqrs;

namespace Vault.Core.Models.Cqrs;

/// <summary>
/// Query payload for listing secrets.
/// </summary>
/// <param name="VaultName">The human-readable vault name.</param>
/// <param name="Limit">Page size.</param>
/// <param name="Offset">Page offset.</param>
/// <param name="NameFilter">Optional name filter.</param>
/// <param name="ShowDeleted">Include deleted secrets when true.</param>
/// <param name="Context">Request context.</param>
public sealed record ListSecretsQuery(
    string VaultName,
    int Limit,
    int Offset,
    string? NameFilter,
    bool ShowDeleted,
    RequestContext Context) : IRequestContextCarrier, IAuditableMessage
{
    /// <inheritdoc/>
    public string Operation => AuditOperations.ListSecrets;

    /// <inheritdoc/>
    public string? SecretName => null;
}

/// <summary>
/// Query payload for reading a secret.
/// </summary>
/// <param name="VaultName">The human-readable vault name.</param>
/// <param name="SecretName">Secret name.</param>
/// <param name="Context">Request context.</param>
public sealed record ReadSecretQuery(
    string VaultName,
    string SecretName,
    RequestContext Context) : IRequestContextCarrier, IAuditableMessage
{
    /// <inheritdoc/>
    public string Operation => AuditOperations.ReadSecret;
}

/// <summary>
/// Command payload for creating a secret.
/// </summary>
/// <param name="VaultName">The human-readable vault name.</param>
/// <param name="Name">Secret name.</param>
/// <param name="Value">Secret plaintext value.</param>
/// <param name="ReaderGroup">Optional reader group.</param>
/// <param name="Context">Request context.</param>
public sealed record CreateSecretCommand(
    string VaultName,
    string Name,
    string Value,
    string? ReaderGroup,
    RequestContext Context) : IRequestContextCarrier, ICommandMessage, IAuditableMessage
{
    /// <inheritdoc/>
    public string Operation => AuditOperations.CreateSecret;

    /// <inheritdoc/>
    public string? SecretName => Name;
}

/// <summary>
/// Command payload for updating a secret.
/// </summary>
/// <param name="VaultName">The human-readable vault name.</param>
/// <param name="SecretName">Secret name.</param>
/// <param name="Value">Optional replacement secret value.</param>
/// <param name="ReaderGroup">Optional replacement reader group.</param>
/// <param name="IfMatchEtag">If-Match header value.</param>
/// <param name="Context">Request context.</param>
public sealed record UpdateSecretCommand(
    string VaultName,
    string SecretName,
    string? Value,
    string? ReaderGroup,
    string IfMatchEtag,
    RequestContext Context) : IRequestContextCarrier, ICommandMessage, IAuditableMessage
{
    /// <inheritdoc/>
    public string Operation => AuditOperations.UpdateSecret;
}

/// <summary>
/// Command payload for soft deleting a secret.
/// </summary>
/// <param name="VaultName">The human-readable vault name.</param>
/// <param name="SecretName">Secret name.</param>
/// <param name="IfMatchEtag">If-Match header value.</param>
/// <param name="Context">Request context.</param>
public sealed record SoftDeleteSecretCommand(
    string VaultName,
    string SecretName,
    string IfMatchEtag,
    RequestContext Context) : IRequestContextCarrier, ICommandMessage, IAuditableMessage
{
    /// <inheritdoc/>
    public string Operation => AuditOperations.DeleteSecret;
}

/// <summary>
/// Command payload for restoring a secret.
/// </summary>
/// <param name="VaultName">The human-readable vault name.</param>
/// <param name="SecretName">Secret name.</param>
/// <param name="Context">Request context.</param>
public sealed record RestoreSecretCommand(
    string VaultName,
    string SecretName,
    RequestContext Context) : IRequestContextCarrier, ICommandMessage, IAuditableMessage
{
    /// <inheritdoc/>
    public string Operation => AuditOperations.RestoreSecret;
}

