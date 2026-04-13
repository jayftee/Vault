// <copyright file="CliAuditSinkTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Services;
using Vault.Command.Test.Fakes;
using Vault.Core.Models.Cqrs;
using Vault.Data.Models;

namespace Vault.Command.Test.Services;

public class CliAuditSinkTests
{
    [Fact]
    public async Task WriteAsync_WithValidEntry_CallsRepositoryInsert()
    {
        var repo = new FakeAuditLogRepository();
        var sink = new CliAuditSink(repo);

        await sink.WriteAsync(ValidEntry());

        Assert.Single(repo.Inserted);
    }

    [Fact]
    public async Task WriteAsync_MapsAllFieldsCorrectly()
    {
        var repo = new FakeAuditLogRepository();
        var sink = new CliAuditSink(repo);
        var correlationId = Guid.NewGuid().ToString();
        var entry = ValidEntry(correlationId);

        await sink.WriteAsync(entry);

        var log = repo.Inserted[0];
        Assert.Equal(entry.VaultName, log.VaultName);
        Assert.Equal(entry.SecretName, log.SecretName);
        Assert.Equal(entry.Operation, log.Operation);
        Assert.Equal(entry.PerformedBy, log.PerformedBy);
        Assert.Equal(entry.PerformedBySid, log.PerformedBySid);
        Assert.Equal(entry.Success, log.Success);
        Assert.Equal(entry.StatusCode, log.StatusCode);
        Assert.Equal(entry.ApiVersion, log.ApiVersion);
        Assert.Equal(Guid.Parse(correlationId), log.CorrelationId);
    }

    [Fact]
    public async Task WriteAsync_WithInvalidCorrelationId_FallsBackToNewGuid()
    {
        var repo = new FakeAuditLogRepository();
        var sink = new CliAuditSink(repo);
        var entry = ValidEntry("not-a-guid");

        await sink.WriteAsync(entry);

        // Should not throw; CorrelationId should be a valid (non-empty) Guid
        Assert.Single(repo.Inserted);
        Assert.NotEqual(Guid.Empty, repo.Inserted[0].CorrelationId);
    }

    [Fact]
    public async Task WriteAsync_WithNullCorrelationId_FallsBackToNewGuid()
    {
        var repo = new FakeAuditLogRepository();
        var sink = new CliAuditSink(repo);
        var entry = new AuditEntry(
            VaultName: "v",
            SecretName: null,
            Operation: "vault.create",
            PerformedBy: "u",
            PerformedBySid: "S-1-5-32-544",
            CallerIp: null,
            Success: true,
            StatusCode: 200,
            Details: null,
            ApiVersion: "cli/v1",
            CorrelationId: null!,
            PerformedAtUtc: DateTime.UtcNow);

        await sink.WriteAsync(entry);

        Assert.Single(repo.Inserted);
        Assert.NotEqual(Guid.Empty, repo.Inserted[0].CorrelationId);
    }

    private static AuditEntry ValidEntry(string correlationId = "") =>
        new(
            VaultName: "my-vault",
            SecretName: null,
            Operation: "vault.create",
            PerformedBy: "DOMAIN\\user",
            PerformedBySid: "S-1-5-32-544",
            CallerIp: null,
            Success: true,
            StatusCode: 200,
            Details: null,
            ApiVersion: "cli/v1",
            CorrelationId: string.IsNullOrEmpty(correlationId) ? Guid.NewGuid().ToString() : correlationId,
            PerformedAtUtc: DateTime.UtcNow);
}
