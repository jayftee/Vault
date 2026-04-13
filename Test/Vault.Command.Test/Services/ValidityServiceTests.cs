// <copyright file="ValidityServiceTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Cryptography.X509Certificates;

using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Command.Services;
using Vault.Command.Test.Fakes;
using Vault.Crypto.Dtos;

namespace Vault.Command.Test.Services;

public class ValidityServiceTests
{
    [Fact]
    public async Task RunAsync_WithNullDto_ReturnsValidationError()
    {
        var service = CreateService();

        var result = await service.RunAsync(null!, CancellationToken.None);

        Assert.Equal((int)ExitCodes.ValidationError, result);
    }

    [Fact]
    public async Task RunAsync_WithNoCertificates_ReturnsSuccess()
    {
        var service = CreateService();

        var result = await service.RunAsync(new ValidityDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_WithNoCertificates_PrintsNoCertificatesMessage()
    {
        var service = CreateService();
        var stdout = new StringWriter();
        var original = Console.Out;
        Console.SetOut(stdout);
        try
        {
            await service.RunAsync(new ValidityDto(), CancellationToken.None);
        }
        finally
        {
            Console.SetOut(original);
        }

        Assert.Contains("No Vault certificates found", stdout.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task RunAsync_WithCertificates_PrintsSoonestExpiryFirst()
    {
        var certManager = new FakeCertificateManager
        {
            ListedCertificates =
            [
                MakeInfo("vault-later", DateTime.UtcNow.AddDays(30)),
                MakeInfo("vault-soon", DateTime.UtcNow.AddDays(5)),
                MakeInfo("vault-mid", DateTime.UtcNow.AddDays(10)),
            ],
        };

        var service = CreateService(certManager: certManager);

        var stdout = new StringWriter();
        var original = Console.Out;
        Console.SetOut(stdout);
        try
        {
            await service.RunAsync(new ValidityDto(), CancellationToken.None);
        }
        finally
        {
            Console.SetOut(original);
        }

        var lines = stdout
            .ToString()
            .Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)
            .Where(l => l.StartsWith("VaultName:", StringComparison.Ordinal))
            .ToList();

        Assert.Equal(3, lines.Count);
        Assert.Contains("vault-soon", lines[0], StringComparison.Ordinal);
        Assert.Contains("vault-mid", lines[1], StringComparison.Ordinal);
        Assert.Contains("vault-later", lines[2], StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_OnSuccess_WritesReadAudit()
    {
        var auditSink = new FakeAuditSink();
        var certManager = new FakeCertificateManager
        {
            ListedCertificates = [MakeInfo("vault-a", DateTime.UtcNow.AddDays(7))],
        };
        var service = CreateService(certManager: certManager, auditSink: auditSink);

        await service.RunAsync(new ValidityDto(), CancellationToken.None);

        Assert.Single(auditSink.Entries);
        var entry = auditSink.Entries[0];
        Assert.Equal("vault.validity", entry.Operation);
        Assert.True(entry.Success);
        Assert.Equal(200, entry.StatusCode);
    }

    [Fact]
    public async Task RunAsync_WhenAuditSinkThrows_StillReturnsSuccess()
    {
        var certManager = new FakeCertificateManager
        {
            ListedCertificates = [MakeInfo("vault-a", DateTime.UtcNow.AddDays(7))],
        };

        var service = new ValidityService(
            certManager,
            new ThrowingAuditSink(),
            new FakeRequestCorrelation());

        var result = await service.RunAsync(new ValidityDto(), CancellationToken.None);

        Assert.Equal((int)ExitCodes.Success, result);
    }

    [Fact]
    public async Task RunAsync_CallsCertificateManagerList()
    {
        var certManager = new FakeCertificateManager
        {
            ListedCertificates = [MakeInfo("vault-a", DateTime.UtcNow.AddDays(7))],
        };
        var service = CreateService(certManager: certManager);

        await service.RunAsync(new ValidityDto(), CancellationToken.None);

        Assert.Equal(1, certManager.ListCallCount);
        Assert.Equal(StoreName.My, certManager.LastListStoreName);
    }

    private static ValidityService CreateService(
        FakeCertificateManager? certManager = null,
        FakeAuditSink? auditSink = null) =>
        new(
            certManager ?? new FakeCertificateManager(),
            auditSink ?? new FakeAuditSink(),
            new FakeRequestCorrelation());

    private static VaultCertificateInfo MakeInfo(string vaultName, DateTime notAfterUtc) =>
        new()
        {
            Thumbprint = Guid.NewGuid().ToString("N").PadLeft(40, 'A')[..40],
            VaultName = vaultName,
            Subject = $"CN=Vault: {vaultName}, O=Vault System, OU=Key Encryption",
            KeySizeInBits = 2048,
            NotBefore = DateTime.UtcNow.AddDays(-1),
            NotAfter = notAfterUtc,
            HasPrivateKey = true,
            IsValid = true,
            HasVaultOid = true,
        };
}
