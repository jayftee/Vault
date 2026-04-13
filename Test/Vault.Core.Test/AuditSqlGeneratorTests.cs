using Vault.Core.Models.Cqrs;
using Vault.Core.Services.Cqrs;

namespace Vault.Core.Test;

public class AuditSqlGeneratorTests
{
    private static AuditEntry MakeEntry(
        string correlationId = "corr-001",
        string vaultName = "my-vault",
        string? secretName = "my-secret",
        string operation = "ReadSecret",
        string? callerIp = "10.0.0.1",
        bool success = true,
        int? statusCode = 200,
        string? details = null,
        string performedBy = "DOMAIN\\user",
        string performedBySid = "S-1-5-32-545",
        string apiVersion = "v1") =>
        new(
            VaultName: vaultName,
            SecretName: secretName,
            Operation: operation,
            PerformedBy: performedBy,
            PerformedBySid: performedBySid,
            CallerIp: callerIp,
            Success: success,
            StatusCode: statusCode,
            Details: details,
            ApiVersion: apiVersion,
            CorrelationId: correlationId,
            PerformedAtUtc: new DateTime(2026, 3, 14, 10, 30, 00, DateTimeKind.Utc));

    [Fact]
    public void Generate_EmptyList_ReturnsScriptWithHeaderOnly()
    {
        var sql = AuditSqlGenerator.Generate([]);

        Assert.Contains("-- Vault audit failover replay script", sql, StringComparison.Ordinal);
        Assert.Contains("-- Entry count: 0", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("INSERT INTO", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_SingleEntry_ContainsInsertStatement()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry()]);

        Assert.Contains("INSERT INTO dbo.VaultAuditLog", sql, StringComparison.Ordinal);
        Assert.Contains("Entry count: 1", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_TwoEntries_ContainsTwoInsertStatements()
    {
        var entries = new[]
        {
            MakeEntry(correlationId: "a"),
            MakeEntry(correlationId: "b"),
        };

        var sql = AuditSqlGenerator.Generate(entries);

        var insertCount = CountOccurrences(sql, "INSERT INTO dbo.VaultAuditLog");
        Assert.Equal(2, insertCount);
        Assert.Contains("Entry count: 2", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_RendersCorrelationId()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(correlationId: "corr-xyz")]);

        Assert.Contains("'corr-xyz'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_RendersVaultName()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(vaultName: "finance-vault")]);

        Assert.Contains("'finance-vault'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_RendersBoolSuccess_AsOne()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(success: true)]);

        Assert.Contains("1,", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_RendersBoolSuccess_AsZero()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(success: false)]);

        Assert.Contains("0,", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_RendersStatusCode()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(statusCode: 403)]);

        Assert.Contains("403,", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_RendersPerformedAtUtcInIso8601()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry()]);

        Assert.Contains("2026-03-14T10:30:00.000Z", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_RendersApiVersion()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(apiVersion: "v2")]);

        Assert.Contains("'v2'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_NullSecretName_RendersAsNull()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(secretName: null)]);

        Assert.Contains("NULL,", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_NullCallerIp_RendersAsNull()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(callerIp: null)]);

        Assert.Contains("NULL,", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_NullStatusCode_RendersAsNull()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(statusCode: null)]);

        Assert.Contains("NULL,", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_NullDetails_RendersAsNull()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(details: null)]);

        // NULL for details column
        Assert.Contains("NULL,", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_VaultNameWithSingleQuote_IsEscaped()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(vaultName: "o'brien-vault")]);

        Assert.Contains("'o''brien-vault'", sql, StringComparison.Ordinal);
        Assert.DoesNotContain("'o'brien-vault'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_OperationWithSingleQuote_IsEscaped()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(operation: "vault's.action")]);

        Assert.Contains("'vault''s.action'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_PerformedByWithSingleQuote_IsEscaped()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(performedBy: "DOMAIN\\O'User")]);

        Assert.Contains("'DOMAIN\\O''User'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_PerformedBySidWithSingleQuote_IsEscaped()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(performedBySid: "S-1-5-32-545'")]);

        Assert.Contains("'S-1-5-32-545'''", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_CorrelationIdWithSingleQuote_IsEscaped()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(correlationId: "it's-corr")]);

        Assert.Contains("'it''s-corr'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_SecretNameWithSingleQuote_IsProperlyEscapedAsNonNull()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(secretName: "a'b")]);

        Assert.Contains("'a''b'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_CallerIpWithSingleQuote_IsEscaped()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(callerIp: "10.0'0.1")]);

        Assert.Contains("'10.0''0.1'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_DetailsWithSingleQuote_IsEscaped()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(details: "it's broken")]);

        Assert.Contains("'it''s broken'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_MultipleSingleQuotes_AllEscaped()
    {
        var sql = AuditSqlGenerator.Generate([MakeEntry(vaultName: "a'b'c")]);

        Assert.Contains("'a''b''c'", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void Generate_HeaderContainsGeneratedTimestamp()
    {
        var sql = AuditSqlGenerator.Generate([]);

        Assert.Contains("-- Generated (local):", sql, StringComparison.Ordinal);
    }

    private static int CountOccurrences(string source, string substring)
    {
        var count = 0;
        var index = 0;
        while ((index = source.IndexOf(substring, index, StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += substring.Length;
        }

        return count;
    }
}
