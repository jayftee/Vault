namespace Vault.Core.Models.Cqrs;

/// <summary>
/// Business-layer audit entry payload.
/// </summary>
public sealed record AuditEntry(
    string VaultName,
    string? SecretName,
    string Operation,
    string PerformedBy,
    string PerformedBySid,
    string? CallerIp,
    bool Success,
    int? StatusCode,
    string? Details,
    string ApiVersion,
    string CorrelationId,
    DateTime PerformedAtUtc);
