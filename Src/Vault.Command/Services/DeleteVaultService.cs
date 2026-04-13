// <copyright file="DeleteVaultService.cs" company="Acme">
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
/// Permanently deletes a vault and all associated data.
/// </summary>
public sealed class DeleteVaultService : IDeleteVaultService
{
    private readonly IVaultRepository _vaultRepository;
    private readonly ISecretRepository _secretRepository;
    private readonly IVaultKeyRepository _vaultKeyRepository;
    private readonly IOwnerGroupChecker _ownerGroupChecker;
    private readonly ITransactionCoordinator _transactionCoordinator;
    private readonly IAuditSink _auditSink;
    private readonly IRequestCorrelation _correlation;
    private readonly Func<string, bool> _confirmer;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<DeleteVaultService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="DeleteVaultService"/> class.
    /// </summary>
    /// <param name="vaultRepository">Vault repository.</param>
    /// <param name="secretRepository">Secret repository.</param>
    /// <param name="vaultKeyRepository">Vault key repository.</param>
    /// <param name="ownerGroupChecker">Owner group membership checker.</param>
    /// <param name="transactionCoordinator">Transaction coordinator.</param>
    /// <param name="auditSink">Audit sink.</param>
    /// <param name="correlation">Request correlation.</param>
    /// <param name="confirmer">
    /// Confirmation function: receives the warning prompt and returns <see langword="true"/>
    /// when the user confirms. Defaults to reading "yes" from Console.
    /// </param>
    /// <param name="loggerFactory">Logger factory.</param>
    public DeleteVaultService(
        IVaultRepository vaultRepository,
        ISecretRepository secretRepository,
        IVaultKeyRepository vaultKeyRepository,
        IOwnerGroupChecker ownerGroupChecker,
        ITransactionCoordinator transactionCoordinator,
        IAuditSink auditSink,
        IRequestCorrelation correlation,
        Func<string, bool>? confirmer = null,
        ILoggerFactory? loggerFactory = null)
    {
        _vaultRepository = Guard.Against.Null(vaultRepository);
        _secretRepository = Guard.Against.Null(secretRepository);
        _vaultKeyRepository = Guard.Against.Null(vaultKeyRepository);
        _ownerGroupChecker = Guard.Against.Null(ownerGroupChecker);
        _transactionCoordinator = Guard.Against.Null(transactionCoordinator);
        _auditSink = Guard.Against.Null(auditSink);
        _correlation = Guard.Against.Null(correlation);
        _confirmer = confirmer ?? CliConfirmation.Confirm;
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<DeleteVaultService>();
    }

    /// <inheritdoc/>
    public async Task<int> RunAsync(DeleteVaultDto dto, CancellationToken cancellationToken)
    {
        if (dto is null)
        {
            return (int)ExitCodes.ValidationError;
        }

        if (string.IsNullOrWhiteSpace(dto.VaultName))
        {
            Console.Error.WriteLine("VaultName is required.");
            return (int)ExitCodes.ValidationError;
        }

        var vault = await _vaultRepository.GetByNameAsync(dto.VaultName, cancellationToken);

        var identity = WindowsIdentity.GetCurrent();
        var performedBy = identity?.Name ?? Environment.UserName;
        var performedBySid = identity?.User?.Value ?? string.Empty;

        if (vault is null || vault.IsDeleted)
        {
            _logger.LogError("Vault {VaultName} was not found.", dto.VaultName);
            Console.Error.WriteLine($"Vault '{dto.VaultName}' was not found.");

            try
            {
                await _auditSink.WriteAsync(
                    new AuditEntry(
                        VaultName: dto.VaultName,
                        SecretName: null,
                        Operation: "vault.delete",
                        PerformedBy: performedBy,
                        PerformedBySid: performedBySid,
                        CallerIp: null,
                        Success: false,
                        StatusCode: 404,
                        Details: "Vault not found.",
                        ApiVersion: CliConstants.ApiVersion,
                        CorrelationId: _correlation.RequestId,
                        PerformedAtUtc: DateTime.UtcNow),
                    cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Audit write failed for vault.delete not-found on vault {VaultName}.", dto.VaultName);
            }

            return (int)ExitCodes.NotFound;
        }

        if (!_ownerGroupChecker.IsCurrentUserMember(vault.OwnerSid))
        {
            _logger.LogError(
                "Access denied: current user is not a member of the owner group for vault {VaultName} ({OwnerSid}).",
                vault.VaultName,
                vault.OwnerSid);
            Console.Error.WriteLine(
                $"Access denied. You must be a member of the owner group '{vault.OwnerSid}' to delete vault '{vault.VaultName}'.");

            try
            {
                await _auditSink.WriteAsync(
                    new AuditEntry(
                        VaultName: vault.VaultName,
                        SecretName: null,
                        Operation: "vault.delete",
                        PerformedBy: performedBy,
                        PerformedBySid: performedBySid,
                        CallerIp: null,
                        Success: false,
                        StatusCode: 403,
                        Details: "Access denied.",
                        ApiVersion: CliConstants.ApiVersion,
                        CorrelationId: _correlation.RequestId,
                        PerformedAtUtc: DateTime.UtcNow),
                    cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Audit write failed for vault.delete access-denied on vault {VaultName}.", vault.VaultName);
            }

            return (int)ExitCodes.AuthorizationError;
        }

        var prompt =
            $"WARNING: This will permanently delete all secrets, vault keys, and the vault record for '{vault.VaultName}'. This action cannot be undone." +
            $"{Environment.NewLine}Type 'yes' to confirm: ";

        if (!_confirmer(prompt))
        {
            Console.WriteLine("Delete cancelled.");
            return (int)ExitCodes.Cancelled;
        }

        _logger.LogInformation("Deleting vault '{VaultName}' (VaultId: {VaultId}).", vault.VaultName, vault.VaultId);

        await using var tx = await _transactionCoordinator.BeginAsync(cancellationToken);

        await _secretRepository.DeleteByVaultIdAsync(vault.VaultId, cancellationToken);
        await _vaultKeyRepository.DeleteByVaultIdAsync(vault.VaultId, cancellationToken);
        await _vaultRepository.DeleteByIdAsync(vault.VaultId, cancellationToken);

        await tx.CommitAsync(cancellationToken);

        try
        {
            await _auditSink.WriteAsync(
                new AuditEntry(
                    VaultName: vault.VaultName,
                    SecretName: null,
                    Operation: "vault.delete",
                    PerformedBy: performedBy,
                    PerformedBySid: performedBySid,
                    CallerIp: null,
                    Success: true,
                    StatusCode: 200,
                    Details: null,
                    ApiVersion: CliConstants.ApiVersion,
                    CorrelationId: _correlation.RequestId,
                    PerformedAtUtc: DateTime.UtcNow),
                cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Audit write failed for vault.delete on vault {VaultName}. The vault was deleted successfully.", vault.VaultName);
        }

        Console.WriteLine($"Vault '{vault.VaultName}' and all associated data deleted successfully.");
        _logger.LogInformation("Delete complete for vault '{VaultName}'.", vault.VaultName);

        return (int)ExitCodes.Success;
    }
}
