// <copyright file="ListVaultsServiceTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;

namespace Vault.Command.Test.Services;

public class ListVaultsServiceTests
{
    [Fact]
    public async Task RunAsync_WithNullDto_ReturnsValidationError()
    {
        var service = CreateService();

        var result = await service.RunAsync(null!, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_WithNoVaults_ReturnsSuccess()
    {
        var service = CreateService();
        var dto = new ListVaultsDto();

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WithMultipleVaults_ReturnsSuccess()
    {
        var repo = new FakeVaultRepository([MakeVault("vault-a"), MakeVault("vault-b")]);
        var service = CreateService(repo);
        var dto = new ListVaultsDto();

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WithSingleVault_ReturnsSuccess()
    {
        var repo = new FakeVaultRepository([MakeVault()]);
        var service = CreateService(repo);
        var dto = new ListVaultsDto();

        var result = await service.RunAsync(dto, CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WithNoVaults_PrintsNoVaultsFoundMessage()
    {
        var service = CreateService();
        var dto = new ListVaultsDto();
        var stdout = new StringWriter();
        var original = Console.Out;
        Console.SetOut(stdout);
        try
        {
            await service.RunAsync(dto, CancellationToken.None);
        }
        finally
        {
            Console.SetOut(original);
        }

        Assert.Contains("No vaults found", stdout.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task RunAsync_WithSingleVault_PrintsVaultName()
    {
        var vault = MakeVault("my-test-vault");
        var repo = new FakeVaultRepository([vault]);
        var service = CreateService(repo);
        var dto = new ListVaultsDto();
        var stdout = new StringWriter();
        var original = Console.Out;
        Console.SetOut(stdout);
        try
        {
            await service.RunAsync(dto, CancellationToken.None);
        }
        finally
        {
            Console.SetOut(original);
        }

        Assert.Contains("my-test-vault", stdout.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WithSingleVault_PrintsAllVaultFields()
    {
        var vault = MakeVault("field-test-vault");
        var repo = new FakeVaultRepository([vault]);
        var service = CreateService(repo);
        var dto = new ListVaultsDto();
        var stdout = new StringWriter();
        var original = Console.Out;
        Console.SetOut(stdout);
        try
        {
            await service.RunAsync(dto, CancellationToken.None);
        }
        finally
        {
            Console.SetOut(original);
        }

        var output = stdout.ToString();
        Assert.Contains("field-test-vault", output, StringComparison.Ordinal);
        Assert.Contains(vault.VaultUsage, output, StringComparison.Ordinal);
        Assert.Contains(vault.OwnerSid, output, StringComparison.Ordinal);
        Assert.Contains(vault.ContributorSid, output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WithMultipleVaults_PrintsAllVaultNames()
    {
        var repo = new FakeVaultRepository([MakeVault("vault-alpha"), MakeVault("vault-beta")]);
        var service = CreateService(repo);
        var dto = new ListVaultsDto();
        var stdout = new StringWriter();
        var original = Console.Out;
        Console.SetOut(stdout);
        try
        {
            await service.RunAsync(dto, CancellationToken.None);
        }
        finally
        {
            Console.SetOut(original);
        }

        var output = stdout.ToString();
        Assert.Contains("vault-alpha", output, StringComparison.Ordinal);
        Assert.Contains("vault-beta", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_OnSuccess_WritesReadAudit()
    {
        var vault = MakeVault();
        var auditSink = new FakeAuditSink();
        var service = CreateService(repo: new FakeVaultRepository([vault]), auditSink: auditSink);

        await service.RunAsync(new ListVaultsDto(), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.list", entry.Operation);
        Assert.True(entry.Success);
        Assert.Equal(200, entry.StatusCode);
    }

    [Fact]
    public async Task RunAsync_WithNoVaults_StillWritesAuditEntry()
    {
        var auditSink = new FakeAuditSink();
        var service = CreateService(auditSink: auditSink);

        await service.RunAsync(new ListVaultsDto(), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.list", entry.Operation);
        Assert.True(entry.Success);
        Assert.Equal(200, entry.StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenAuditSinkThrows_StillReturnsSuccess()
    {
        var vault = MakeVault();
        var service = new ListVaultsService(
            new FakeVaultRepository([vault]),
            new ThrowingAuditSink(),
            new FakeRequestCorrelation());

        var result = await service.RunAsync(new ListVaultsDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_ForwardsCancellationTokenToListAsync()
    {
        var repo = new FakeVaultRepository([MakeVault()]);
        var service = CreateService(repo);
        var cts = new CancellationTokenSource();

        await service.RunAsync(new ListVaultsDto(), cts.Token);

        Assert.Equal(cts.Token, repo.LastListCancellationToken);
    }

    private static ListVaultsService CreateService(FakeVaultRepository? repo = null, FakeAuditSink? auditSink = null) =>
    new(repo ?? new FakeVaultRepository(), auditSink ?? new FakeAuditSink(), new FakeRequestCorrelation());

    private static Vault.Data.Models.Vault MakeVault(string name = "test-vault") =>
        new(
            Guid.NewGuid(),
            name,
            "usage",
            "S-1-5-32-544",
            "S-1-5-32-545",
            false,
            "system",
            DateTime.UtcNow,
            "system",
            DateTime.UtcNow);
}
