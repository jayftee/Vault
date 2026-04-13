// <copyright file="UpdateVaultService.cs" company="Acme">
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
/// Updates the mutable fields of an existing vault.
/// </summary>
/// <remarks>
/// Only <c>VaultUsage</c> and <c>ContributorSid</c> may be changed.
/// <c>VaultName</c> is an immutable key used by secrets and keys and cannot be renamed.
/// </remarks>
public sealed class UpdateVaultService : IUpdateVaultService
{
    private readonly IVaultRepository _vaultRepository;
    private readonly IOwnerGroupChecker _ownerGroupChecker;
    private readonly ITransactionCoordinator _transactionCoordinator;
    private readonly IAuditSink _auditSink;
    private readonly IRequestCorrelation _correlation;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<UpdateVaultService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="UpdateVaultService"/> class.
    /// </summary>
    /// <param name="vaultRepository">Vault repository.</param>
    /// <param name="ownerGroupChecker">Owner group membership checker.</param>
    /// <param name="transactionCoordinator">Transaction coordinator.</param>
    /// <param name="auditSink">Audit sink.</param>
    /// <param name="correlation">Request correlation.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public UpdateVaultService(IVaultRepository vaultRepository, IOwnerGroupChecker ownerGroupChecker, ITransactionCoordinator transactionCoordinator, IAuditSink auditSink, IRequestCorrelation correlation, ILoggerFactory? loggerFactory = null)
    {
        _vaultRepository = Guard.Against.Null(vaultRepository);
        _ownerGroupChecker = Guard.Against.Null(ownerGroupChecker);
        _transactionCoordinator = Guard.Against.Null(transactionCoordinator);
        _auditSink = Guard.Against.Null(auditSink);
        _correlation = Guard.Against.Null(correlation);
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<UpdateVaultService>();

        _logger.LogDebug("{UpdateVaultService} initialized.", nameof(UpdateVaultService));
    }

    /// <inheritdoc/>
    public async Task<int> RunAsync(UpdateVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(RunAsync));

        if (dto is null)
        {
            _logger.LogError("{Method}: DTO payload is required.", nameof(RunAsync));

            return (int)ExitCodes.ValidationError;
        }

        if (string.IsNullOrWhiteSpace(dto.VaultName))
        {
            _logger.LogError("{Method}: VaultName is required.", nameof(RunAsync));

            return (int)ExitCodes.ValidationError;
        }

        if (dto.VaultUsage is null && dto.ContributorSid is null)
        {
            _logger.LogError("{Method}: At least one of VaultUsage or ContributorSid must be provided.", nameof(RunAsync));

            return (int)ExitCodes.ValidationError;
        }

        var existing = await _vaultRepository.GetByNameAsync(dto.VaultName, cancellationToken);

        var identity = WindowsIdentity.GetCurrent();
        var modifiedBy = identity?.Name ?? Environment.UserName;
        var modifiedBySid = identity?.User?.Value ?? string.Empty;
        var utcNow = DateTime.UtcNow;

        if (existing is null || existing.IsDeleted)
        {
            _logger.LogError("Vault {VaultName} was not found.", dto.VaultName);
            Console.Error.WriteLine($"Vault '{dto.VaultName}' was not found.");

            try
            {
                await _auditSink.WriteAsync(
                    new AuditEntry(
                        VaultName: dto.VaultName,
                        SecretName: null,
                        Operation: "vault.update",
                        PerformedBy: modifiedBy,
                        PerformedBySid: modifiedBySid,
                        CallerIp: null,
                        Success: false,
                        StatusCode: 404,
                        Details: "Vault not found.",
                        ApiVersion: CliConstants.ApiVersion,
                        CorrelationId: _correlation.RequestId,
                        PerformedAtUtc: utcNow),
                    cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Audit write failed for vault.update not-found on vault {VaultName}.", dto.VaultName);
            }

            return (int)ExitCodes.NotFound;
        }

        if (!_ownerGroupChecker.IsCurrentUserMember(existing.OwnerSid))
        {
            _logger.LogError(
                "Access denied: current user is not a member of the owner group for vault {VaultName} ({OwnerSid}).",
                existing.VaultName,
                existing.OwnerSid);
            Console.Error.WriteLine(
                $"Access denied. You must be a member of the owner group '{existing.OwnerSid}' to update vault '{existing.VaultName}'.");

            try
            {
                await _auditSink.WriteAsync(
                    new AuditEntry(
                        VaultName: existing.VaultName,
                        SecretName: null,
                        Operation: "vault.update",
                        PerformedBy: modifiedBy,
                        PerformedBySid: modifiedBySid,
                        CallerIp: null,
                        Success: false,
                        StatusCode: 403,
                        Details: "Access denied.",
                        ApiVersion: CliConstants.ApiVersion,
                        CorrelationId: _correlation.RequestId,
                        PerformedAtUtc: utcNow),
                    cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Audit write failed for vault.update access-denied on vault {VaultName}.", existing.VaultName);
            }

            return (int)ExitCodes.AuthorizationError;
        }

        var updated = existing with
        {
            VaultUsage = dto.VaultUsage ?? existing.VaultUsage,
            ContributorSid = dto.ContributorSid ?? existing.ContributorSid,
            ModifiedBy = modifiedBy,
            ModifiedAt = utcNow,
        };

        await using var tx = await _transactionCoordinator.BeginAsync(cancellationToken);

        await _vaultRepository.UpdateAsync(updated, cancellationToken);

        await tx.CommitAsync(cancellationToken);

        try
        {
            await _auditSink.WriteAsync(
                new AuditEntry(
                    VaultName: updated.VaultName,
                    SecretName: null,
                    Operation: "vault.update",
                    PerformedBy: modifiedBy,
                    PerformedBySid: modifiedBySid,
                    CallerIp: null,
                    Success: true,
                    StatusCode: 200,
                    Details: null,
                    ApiVersion: CliConstants.ApiVersion,
                    CorrelationId: _correlation.RequestId,
                    PerformedAtUtc: utcNow),
                cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Audit write failed for vault.update on vault {VaultName}. The vault was updated successfully.", updated.VaultName);
        }

        _logger.LogInformation("Updated vault {VaultName} ({VaultId}).", updated.VaultName, updated.VaultId);

        Console.WriteLine("Vault Updated:");
        Console.WriteLine();
        Console.WriteLine("--- VAULT ---");
        Console.WriteLine($"VaultId: [{updated.VaultId}]");
        Console.WriteLine($"VaultName: [{updated.VaultName}]");
        Console.WriteLine($"VaultUsage: [{updated.VaultUsage}]");
        Console.WriteLine($"OwnerSid: [{updated.OwnerSid}]");
        Console.WriteLine($"ContributorSid: [{updated.ContributorSid}]");

        return (int)ExitCodes.Success;
    }
}
