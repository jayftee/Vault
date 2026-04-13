// <copyright file="ListVaultsService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Principal;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Common.Correlation;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models.Cqrs;
using Vault.Data.Interfaces;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Lists vault rows.
/// </summary>
public sealed class ListVaultsService : IListVaultsService
{
    private readonly IVaultRepository _vaultRepository;
    private readonly IAuditSink _auditSink;
    private readonly IRequestCorrelation _correlation;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<ListVaultsService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="ListVaultsService"/> class.
    /// </summary>
    /// <param name="vaultRepository">Vault repository.</param>
    /// <param name="auditSink">Audit sink.</param>
    /// <param name="correlation">Request correlation.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public ListVaultsService(IVaultRepository vaultRepository, IAuditSink auditSink, IRequestCorrelation correlation, ILoggerFactory? loggerFactory = null)
    {
        _vaultRepository = Guard.Against.Null(vaultRepository);
        _auditSink = Guard.Against.Null(auditSink);
        _correlation = Guard.Against.Null(correlation);
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<ListVaultsService>();
    }

    /// <inheritdoc/>
    public async Task<int> RunAsync(ListVaultsDto dto, CancellationToken cancellationToken)
    {
        if (dto is null)
        {
            return (int)ExitCodes.ValidationError;
        }

        var vaults = await _vaultRepository.ListAsync(cancellationToken);

        if (vaults.Count == 0)
        {
            Console.WriteLine("No vaults found.");
        }
        else
        {
            foreach (var vault in vaults)
            {
                Console.WriteLine("----- VAULT START -----");
                Console.WriteLine($"VaultName: {vault.VaultName}");
                Console.WriteLine($"VaultUsage: {vault.VaultUsage}");
                Console.WriteLine($"OwnerSid: {vault.OwnerSid}");
                Console.WriteLine($"ContributorSid: {vault.ContributorSid}");
                Console.WriteLine($"CreatedAtUtc: {vault.CreatedAt:O}");
                Console.WriteLine("------ VAULT END ------\n");
            }
        }

        _logger.LogInformation("Listed {Count} vault(s).", vaults.Count);

        var identity = WindowsIdentity.GetCurrent();
        var performedBy = identity?.Name ?? Environment.UserName;
        var performedBySid = identity?.User?.Value ?? string.Empty;

        try
        {
            await _auditSink.WriteAsync(
                new AuditEntry(
                    VaultName: string.Empty,
                    SecretName: null,
                    Operation: "vault.list",
                    PerformedBy: performedBy,
                    PerformedBySid: performedBySid,
                    CallerIp: null,
                    Success: true,
                    StatusCode: 200,
                    Details: $"Listed {vaults.Count} vault(s).",
                    ApiVersion: CliConstants.ApiVersion,
                    CorrelationId: _correlation.RequestId,
                    PerformedAtUtc: DateTime.UtcNow),
                cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Audit write failed for vault.list.");
        }

        return (int)ExitCodes.Success;
    }
}
