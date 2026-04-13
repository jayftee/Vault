// <copyright file="AuditLog.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Data.Models;

/// <summary>
/// Represents an audit log entry for vault operations.
/// </summary>
public record AuditLog(
    long LogId,
    Guid CorrelationId,
    string? VaultName,
    string? SecretName,
    string Operation,
    string? IPAddress,
    bool Success,
    int? StatusCode,
    string? Details,
    string PerformedBy,
    string PerformedBySid,
    string ApiVersion,
    DateTime PerformedAt);
