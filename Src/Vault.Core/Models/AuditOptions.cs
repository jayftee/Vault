namespace Vault.Core.Models;

/// <summary>
/// Configuration options for the audit log queue and drain behaviour.
/// Bind from the "AuditLog" configuration section.
/// </summary>
public sealed class AuditOptions
{
    /// <summary>
    /// Gets or sets a value indicating whether mutation operations
    /// (create, update, soft-delete, restore) are written to the audit log.
    /// </summary>
    public bool EnableMutationAudit { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether read operations
    /// (get, list) are written to the audit log.
    /// </summary>
    public bool EnableReadAudit { get; set; } = true;

    /// <summary>
    /// Gets or sets the maximum number of audit entries held in the
    /// in-memory channel before back-pressure kicks in (TryWrite returns false).
    /// </summary>
    public int QueueCapacity { get; set; } = 1000;

    /// <summary>
    /// Gets or sets the number of queued entries that triggers an early flush,
    /// independently of the timer.
    /// </summary>
    public int FlushBatchSize { get; set; } = 100;

    /// <summary>
    /// Gets or sets the maximum number of minutes between flushes,
    /// regardless of queue depth.
    /// </summary>
    public int FlushIntervalMinutes { get; set; } = 5;

    /// <summary>
    /// Gets or sets the directory path where failed-flush SQL INSERT files
    /// are written (e.g. "C:\Vault\AuditFailover").
    /// </summary>
    public string FailoverSqlPath { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets a comma-separated list of e-mail addresses that receive
    /// an alert notification when a flush fails.
    /// </summary>
    public string AlertRecipients { get; set; } = string.Empty;
}
