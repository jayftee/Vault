using System.Globalization;
using System.Text;

using Vault.Core.Models.Cqrs;

namespace Vault.Core.Services.Cqrs;

/// <summary>
/// Generates syntactically valid T-SQL INSERT scripts from a batch of <see cref="AuditEntry"/> records.
/// All string values are escaped (single quotes doubled) so the output is safe to run directly
/// against SQL Server without parameterisation.
/// </summary>
public static class AuditSqlGenerator
{
    /// <summary>
    /// Renders a batch of audit entries as a T-SQL INSERT script.
    /// <see cref="AuditEntry.PerformedAtUtc"/> values are written in UTC ISO-8601 format.
    /// </summary>
    /// <param name="entries">The audit entries to render.</param>
    /// <returns>A string containing one INSERT statement per entry.</returns>
    public static string Generate(IReadOnlyList<AuditEntry> entries)
    {
        var sb = new StringBuilder();
        sb.AppendLine("-- Vault audit failover replay script");
        sb.AppendLine(CultureInfo.InvariantCulture, $"-- Generated (local): {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"-- Entry count: {entries.Count}");
        sb.AppendLine();

        foreach (var e in entries)
        {
            sb.AppendLine("INSERT INTO dbo.VaultAuditLog");
            sb.AppendLine("    (CorrelationId, VaultName, SecretName, Operation, IPAddress,");
            sb.AppendLine("     Success, StatusCode, Details, PerformedBy, PerformedBySid, ApiVersion, PerformedAt)");
            sb.AppendLine("VALUES");
            sb.AppendLine(CultureInfo.InvariantCulture, $"    ('{Escape(e.CorrelationId)}',");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     '{Escape(e.VaultName)}',");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     {NullableString(e.SecretName)},");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     '{Escape(e.Operation)}',");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     {NullableString(e.CallerIp)},");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     {(e.Success ? 1 : 0)},");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     {(e.StatusCode.HasValue ? e.StatusCode.Value.ToString(CultureInfo.InvariantCulture) : "NULL")},");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     {NullableString(e.Details)},");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     '{Escape(e.PerformedBy)}',");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     '{Escape(e.PerformedBySid)}',");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     '{Escape(e.ApiVersion)}',");
            sb.AppendLine(CultureInfo.InvariantCulture, $"     '{e.PerformedAtUtc:yyyy-MM-ddTHH:mm:ss.fffZ}');");
            sb.AppendLine();
        }

        return sb.ToString();
    }

    private static string Escape(string value) => value.Replace("'", "''");

    private static string NullableString(string? value) =>
        value is null ? "NULL" : $"'{Escape(value)}'";
}
