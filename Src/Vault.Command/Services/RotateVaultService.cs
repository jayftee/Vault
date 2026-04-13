// <copyright file="RotateVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Principal;
using System.Text;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Common.Correlation;
using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models;
using Vault.Core.Models.Cqrs;
using Vault.Crypto.Dtos;
using Vault.Crypto.Interfaces;
using Vault.Crypto.Models;
using Vault.Data.Interfaces;
using Vault.Data.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Rotates a vault encryption certificate and re-encrypts all active secrets.
/// </summary>
public sealed class RotateVaultService : IRotateVaultService
{
    private readonly ICertificateManager _certificateManager;
    private readonly ISecretCryptoService _secretCryptoService;
    private readonly IVaultRepository _vaultRepository;
    private readonly IVaultKeyRepository _vaultKeyRepository;
    private readonly ISecretRepository _secretRepository;
    private readonly IOwnerGroupChecker _ownerGroupChecker;
    private readonly ITransactionCoordinator _transactionCoordinator;
    private readonly IAuditSink _auditSink;
    private readonly IRequestCorrelation _correlation;
    private readonly string? _privateKeyGrantIdentity;
    private readonly Func<string, string?> _lineReader;
    private readonly Func<string, string?> _maskedLineReader;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<RotateVaultService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="RotateVaultService"/> class.
    /// </summary>
    /// <param name="certificateManager">Certificate manager.</param>
    /// <param name="secretCryptoService">Secret crypto service.</param>
    /// <param name="vaultRepository">Vault repository.</param>
    /// <param name="vaultKeyRepository">Vault key repository.</param>
    /// <param name="secretRepository">Secret repository.</param>
    /// <param name="ownerGroupChecker">Owner group membership checker.</param>
    /// <param name="transactionCoordinator">Transaction coordinator.</param>
    /// <param name="auditSink">Audit sink.</param>
    /// <param name="correlation">Request correlation.</param>
    /// <param name="cryptoOptions">Crypto options.</param>
    /// <param name="lineReader">Optional line reader for prompts.</param>
    /// <param name="maskedLineReader">Optional masked line reader for secrets.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public RotateVaultService(
        ICertificateManager certificateManager,
        ISecretCryptoService secretCryptoService,
        IVaultRepository vaultRepository,
        IVaultKeyRepository vaultKeyRepository,
        ISecretRepository secretRepository,
        IOwnerGroupChecker ownerGroupChecker,
        ITransactionCoordinator transactionCoordinator,
        IAuditSink auditSink,
        IRequestCorrelation correlation,
        IOptions<CryptoServiceOptions>? cryptoOptions = null,
        Func<string, string?>? lineReader = null,
        Func<string, string?>? maskedLineReader = null,
        ILoggerFactory? loggerFactory = null)
    {
        _certificateManager = Guard.Against.Null(certificateManager);
        _secretCryptoService = Guard.Against.Null(secretCryptoService);
        _vaultRepository = Guard.Against.Null(vaultRepository);
        _vaultKeyRepository = Guard.Against.Null(vaultKeyRepository);
        _secretRepository = Guard.Against.Null(secretRepository);
        _ownerGroupChecker = Guard.Against.Null(ownerGroupChecker);
        _transactionCoordinator = Guard.Against.Null(transactionCoordinator);
        _auditSink = Guard.Against.Null(auditSink);
        _correlation = Guard.Against.Null(correlation);
        _privateKeyGrantIdentity = cryptoOptions?.Value.PrivateKeyGrantIdentity;
        _lineReader = lineReader ?? PromptLine;
        _maskedLineReader = maskedLineReader ?? ReadMaskedLine;

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<RotateVaultService>();
    }

    /// <inheritdoc/>
    public async Task<int> RunAsync(RotateVaultDto dto, CancellationToken cancellationToken)
    {
        var identity = WindowsIdentity.GetCurrent();
        var performedBy = identity?.Name ?? Environment.UserName;
        var performedBySid = identity?.User?.Value ?? string.Empty;
        var nowUtc = DateTime.UtcNow;

        var exportRequested = !string.IsNullOrWhiteSpace(dto?.ExportPath);
        var exportCompleted = false;
        var rotationCommitted = false;
        var oldCertificateRemoved = false;
        var reencryptedCount = 0;
        string? oldThumbprint = null;
        string? newThumbprint = null;
        string? vaultNameForAudit = dto?.VaultName;

        var installedNewCertificate = false;

        try
        {
            if (dto is null)
            {
                Console.Error.WriteLine("Error: DTO payload is required.");
                return await CompleteAsync(
                    code: ExitCodes.ValidationError,
                    outcome: "ValidationError",
                    success: false,
                    statusCode: 400,
                    details: "DTO payload is required.",
                    performedBy,
                    performedBySid,
                    vaultNameForAudit,
                    oldThumbprint,
                    newThumbprint,
                    reencryptedCount,
                    rotationCommitted,
                    exportRequested,
                    exportCompleted,
                    oldCertificateRemoved,
                    cancellationToken);
            }

            if (string.IsNullOrWhiteSpace(dto.VaultName))
            {
                Console.Error.WriteLine("Error: VaultName is required.");
                return await CompleteAsync(
                    code: ExitCodes.ValidationError,
                    outcome: "ValidationError",
                    success: false,
                    statusCode: 400,
                    details: "VaultName is required.",
                    performedBy,
                    performedBySid,
                    dto.VaultName,
                    oldThumbprint,
                    newThumbprint,
                    reencryptedCount,
                    rotationCommitted,
                    exportRequested,
                    exportCompleted,
                    oldCertificateRemoved,
                    cancellationToken);
            }

            vaultNameForAudit = dto.VaultName;

            if (exportRequested && string.IsNullOrWhiteSpace(dto.ExportPath))
            {
                Console.Error.WriteLine("Error: ExportPath must not be empty when provided.");
                return await CompleteAsync(
                    code: ExitCodes.ValidationError,
                    outcome: "ValidationError",
                    success: false,
                    statusCode: 400,
                    details: "ExportPath must not be empty when provided.",
                    performedBy,
                    performedBySid,
                    dto.VaultName,
                    oldThumbprint,
                    newThumbprint,
                    reencryptedCount,
                    rotationCommitted,
                    exportRequested,
                    exportCompleted,
                    oldCertificateRemoved,
                    cancellationToken);
            }

            var vault = await _vaultRepository.GetByNameAsync(dto.VaultName, cancellationToken);
            if (vault is null || vault.IsDeleted)
            {
                Console.Error.WriteLine($"Vault '{dto.VaultName}' was not found.");
                return await CompleteAsync(
                    code: ExitCodes.NotFound,
                    outcome: "NotFound",
                    success: false,
                    statusCode: 404,
                    details: "Vault not found.",
                    performedBy,
                    performedBySid,
                    dto.VaultName,
                    oldThumbprint,
                    newThumbprint,
                    reencryptedCount,
                    rotationCommitted,
                    exportRequested,
                    exportCompleted,
                    oldCertificateRemoved,
                    cancellationToken);
            }

            if (!_ownerGroupChecker.IsCurrentUserMember(vault.OwnerSid))
            {
                Console.Error.WriteLine($"Access denied. You must be a member of '{vault.OwnerSid}' to rotate vault '{vault.VaultName}'.");
                return await CompleteAsync(
                    code: ExitCodes.AuthorizationError,
                    outcome: "AuthorizationError",
                    success: false,
                    statusCode: 403,
                    details: "Access denied.",
                    performedBy,
                    performedBySid,
                    vault.VaultName,
                    oldThumbprint,
                    newThumbprint,
                    reencryptedCount,
                    rotationCommitted,
                    exportRequested,
                    exportCompleted,
                    oldCertificateRemoved,
                    cancellationToken);
            }

            var confirmation = _lineReader(
                $"WARNING: You are about to rotate the encryption key for vault '{vault.VaultName}'.{Environment.NewLine}" +
                "All active secrets will be re-encrypted. This cannot be undone." +
                $"{Environment.NewLine}Type the vault name to confirm: ");

            if (!string.Equals(confirmation, vault.VaultName, StringComparison.Ordinal))
            {
                Console.WriteLine("Rotation cancelled.");
                return await CompleteAsync(
                    code: ExitCodes.Cancelled,
                    outcome: "Cancelled",
                    success: false,
                    statusCode: 400,
                    details: "Confirmation failed.",
                    performedBy,
                    performedBySid,
                    vault.VaultName,
                    oldThumbprint,
                    newThumbprint,
                    reencryptedCount,
                    rotationCommitted,
                    exportRequested,
                    exportCompleted,
                    oldCertificateRemoved,
                    cancellationToken);
            }

            var oldKey = await _vaultKeyRepository.GetActiveKeyAsync(vault.VaultId, cancellationToken);
            if (oldKey is null)
            {
                Console.Error.WriteLine("Error: vault has no active key.");
                return await CompleteAsync(
                    code: ExitCodes.UnexpectedError,
                    outcome: "UnexpectedError",
                    success: false,
                    statusCode: 500,
                    details: "Vault has no active key.",
                    performedBy,
                    performedBySid,
                    vault.VaultName,
                    oldThumbprint,
                    newThumbprint,
                    reencryptedCount,
                    rotationCommitted,
                    exportRequested,
                    exportCompleted,
                    oldCertificateRemoved,
                    cancellationToken);
            }

            oldThumbprint = oldKey.Thumbprint;

            var contexts = await _secretRepository.GetAllActiveReadContextsAsync(vault.VaultName, cancellationToken);
            _logger.LogInformation("Loaded {Count} active secrets for rotation on vault {VaultName}.", contexts.Count, vault.VaultName);

            using var certificateResult = _certificateManager.CreateVaultCertificate(
                new VaultCertificateOptions
                {
                    VaultName = vault.VaultName,
                    ValidityPeriodDays = 730,
                    CertificateBindingId = Guid.NewGuid(),
                    MarkKeyAsExportable = exportRequested,
                });

            newThumbprint = certificateResult.Thumbprint;
            var newKey = new VaultKey(
                VaultKeyId: Guid.NewGuid(),
                VaultId: vault.VaultId,
                Thumbprint: certificateResult.Thumbprint,
                BindingId: certificateResult.CertificateBindingId,
                KeyVersion: oldKey.KeyVersion + 1,
                IsActive: false,
                CreatedBy: performedBy,
                CreatedAt: nowUtc,
                ModifiedBy: performedBy,
                ModifiedAt: nowUtc);

            _certificateManager.InstallCertificate(certificateResult.Certificate);
            installedNewCertificate = true;

            if (!string.IsNullOrWhiteSpace(_privateKeyGrantIdentity))
            {
                _certificateManager.GrantPrivateKeyAccess(newThumbprint, _privateKeyGrantIdentity);
            }

            var updates = new List<RotatedSecretUpdate>(contexts.Count);
            foreach (var context in contexts)
            {
                if (context.SecretId is null ||
                    context.Ciphertext is null ||
                    context.Nonce is null ||
                    context.EncryptedDek is null ||
                    context.Version is null ||
                    context.ReaderSid is null)
                {
                    throw new InvalidOperationException("Active secret context is missing required fields.");
                }

                using var plaintextSecret = await _secretCryptoService.DecryptAsync(
                    oldKey.Thumbprint,
                    oldKey.BindingId,
                    context.EncryptedDek,
                    context.Nonce,
                    context.Ciphertext,
                    cancellationToken);

                string plaintext = string.Empty;
                plaintextSecret.ConsumeBytes(span => plaintext = Encoding.UTF8.GetString(span));

                EncryptedSecretMaterial encrypted = await _secretCryptoService.EncryptAsync(
                    plaintext,
                    newKey.Thumbprint,
                    newKey.BindingId,
                    cancellationToken);

                updates.Add(new RotatedSecretUpdate(
                    context.SecretId.Value,
                    context.Version,
                    encrypted.Ciphertext,
                    encrypted.Nonce,
                    encrypted.EncryptedDek,
                    context.ReaderSid,
                    performedBy,
                    nowUtc));

                reencryptedCount++;
            }

            await using (var tx = await _transactionCoordinator.BeginAsync(cancellationToken))
            {
                await _vaultKeyRepository.CreateAsync(newKey, cancellationToken);

                foreach (var update in updates)
                {
                    var result = await _secretRepository.UpdateAndReturnIfVersionMatchesAsync(
                        update.SecretId,
                        update.ExpectedVersion,
                        update.Ciphertext,
                        update.Nonce,
                        update.EncryptedDek,
                        update.ReaderSid,
                        update.ModifiedBy,
                        update.ModifiedAt,
                        cancellationToken);

                    if (result is null)
                    {
                        await tx.RollbackAsync(cancellationToken);
                        throw new RotationConflictException("Secret update version mismatch detected.");
                    }
                }

                await _vaultKeyRepository.ActivateKeyAsync(newKey.VaultKeyId, performedBy, nowUtc, cancellationToken);
                await _vaultKeyRepository.DeactivateKeyAsync(oldKey.VaultKeyId, performedBy, nowUtc, cancellationToken);

                await tx.CommitAsync(cancellationToken);
            }

            rotationCommitted = true;
            _logger.LogInformation(
                "Key rotation committed. Vault={VaultName}, OldThumb={OldThumb}, NewThumb={NewThumb}, Secrets={Count}.",
                vault.VaultName,
                oldThumbprint,
                newThumbprint,
                reencryptedCount);

            if (exportRequested)
            {
                var password = _maskedLineReader("Enter PFX export password: ");
                var confirmPassword = _maskedLineReader("Confirm PFX export password: ");

                if (string.IsNullOrEmpty(password) || !string.Equals(password, confirmPassword, StringComparison.Ordinal))
                {
                    Console.WriteLine("Rotation committed. Certificate export skipped by operator.");
                }
                else
                {
                    _certificateManager.ExportCertificateToPfx(newThumbprint, dto.ExportPath!, password);
                    exportCompleted = true;
                    Console.WriteLine($"Certificate exported to: {dto.ExportPath}");
                }
            }

            try
            {
                _certificateManager.RemoveCertificate(oldThumbprint);
                oldCertificateRemoved = true;
            }
            catch (Exception removeEx)
            {
                _logger.LogError(removeEx, "Rotation committed, but failed to remove old certificate {Thumbprint}.", oldThumbprint);
                Console.Error.WriteLine($"Rotation committed, but old certificate cleanup failed. Remove thumbprint {oldThumbprint} immediately.");

                return await CompleteAsync(
                    code: ExitCodes.UnexpectedError,
                    outcome: "UnexpectedError",
                    success: false,
                    statusCode: 500,
                    details: "Rotation committed but old certificate cleanup failed.",
                    performedBy,
                    performedBySid,
                    vault.VaultName,
                    oldThumbprint,
                    newThumbprint,
                    reencryptedCount,
                    rotationCommitted,
                    exportRequested,
                    exportCompleted,
                    oldCertificateRemoved,
                    cancellationToken);
            }

            Console.WriteLine($"Vault '{vault.VaultName}' rotated successfully.");

            return await CompleteAsync(
                code: ExitCodes.Success,
                outcome: "Success",
                success: true,
                statusCode: 200,
                details: null,
                performedBy,
                performedBySid,
                vault.VaultName,
                oldThumbprint,
                newThumbprint,
                reencryptedCount,
                rotationCommitted,
                exportRequested,
                exportCompleted,
                oldCertificateRemoved,
                cancellationToken);
        }
        catch (RotationConflictException ex)
        {
            _logger.LogWarning(ex, "Rotation aborted due to optimistic concurrency conflict.");
            Console.Error.WriteLine("Conflict: one or more secrets changed during rotation. Re-run rotation.");

            if (installedNewCertificate && !rotationCommitted && !string.IsNullOrWhiteSpace(newThumbprint))
            {
                TryRemoveCertificateBestEffort(newThumbprint);
            }

            return await CompleteAsync(
                code: ExitCodes.Conflict,
                outcome: "Conflict",
                success: false,
                statusCode: 409,
                details: "Secret version mismatch during rotation.",
                performedBy,
                performedBySid,
                vaultNameForAudit,
                oldThumbprint,
                newThumbprint,
                reencryptedCount,
                rotationCommitted,
                exportRequested,
                exportCompleted,
                oldCertificateRemoved,
                cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error during rotate operation for vault {VaultName}.", vaultNameForAudit);
            Console.Error.WriteLine("Unexpected error during rotation. See logs for details.");

            if (installedNewCertificate && !rotationCommitted && !string.IsNullOrWhiteSpace(newThumbprint))
            {
                TryRemoveCertificateBestEffort(newThumbprint);
            }

            return await CompleteAsync(
                code: ExitCodes.UnexpectedError,
                outcome: "UnexpectedError",
                success: false,
                statusCode: 500,
                details: "Unexpected error during rotation.",
                performedBy,
                performedBySid,
                vaultNameForAudit,
                oldThumbprint,
                newThumbprint,
                reencryptedCount,
                rotationCommitted,
                exportRequested,
                exportCompleted,
                oldCertificateRemoved,
                cancellationToken);
        }
    }

    private async Task<int> CompleteAsync(
        ExitCodes code,
        string outcome,
        bool success,
        int statusCode,
        string? details,
        string performedBy,
        string performedBySid,
        string? vaultName,
        string? oldThumbprint,
        string? newThumbprint,
        int reencryptedCount,
        bool rotationCommitted,
        bool exportRequested,
        bool exportCompleted,
        bool oldCertificateRemoved,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(vaultName))
        {
            try
            {
                var auditDetails = BuildAuditDetails(
                    outcome,
                    details,
                    oldThumbprint,
                    newThumbprint,
                    reencryptedCount,
                    rotationCommitted,
                    exportRequested,
                    exportCompleted,
                    oldCertificateRemoved);

                await _auditSink.WriteAsync(
                    new AuditEntry(
                        VaultName: vaultName,
                        SecretName: null,
                        Operation: AuditOperations.RotateVault,
                        PerformedBy: performedBy,
                        PerformedBySid: performedBySid,
                        CallerIp: null,
                        Success: success,
                        StatusCode: statusCode,
                        Details: auditDetails,
                        ApiVersion: CliConstants.ApiVersion,
                        CorrelationId: _correlation.RequestId,
                        PerformedAtUtc: DateTime.UtcNow),
                    cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Audit write failed for vault.rotate on vault {VaultName}.", vaultName);
            }
        }

        return (int)code;
    }

    private string BuildAuditDetails(
        string outcome,
        string? details,
        string? oldThumbprint,
        string? newThumbprint,
        int reencryptedCount,
        bool rotationCommitted,
        bool exportRequested,
        bool exportCompleted,
        bool oldCertificateRemoved)
    {
        return
            $"Outcome={outcome}; " +
            $"RotationCommitted={rotationCommitted}; " +
            $"ExportRequested={exportRequested}; " +
            $"ExportCompleted={exportCompleted}; " +
            $"OldCertificateRemoved={oldCertificateRemoved}; " +
            $"SecretsReEncrypted={reencryptedCount}; " +
            $"OldThumbprint={oldThumbprint ?? "n/a"}; " +
            $"NewThumbprint={newThumbprint ?? "n/a"}; " +
            $"Details={details ?? "none"}";
    }

    private void TryRemoveCertificateBestEffort(string thumbprint)
    {
        try
        {
            _certificateManager.RemoveCertificate(thumbprint);
            _logger.LogWarning("Removed certificate {Thumbprint} from store after failed rotation attempt.", thumbprint);
        }
        catch (Exception cleanupEx)
        {
            _logger.LogError(cleanupEx, "Failed to remove certificate {Thumbprint} after failed rotation attempt.", thumbprint);
        }
    }

    private string? PromptLine(string prompt)
    {
        Console.Write(prompt);
        return Console.ReadLine();
    }

    private string? ReadMaskedLine(string prompt)
    {
        Console.Write(prompt);

        var chars = new List<char>();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                break;
            }

            if (key.Key == ConsoleKey.Escape)
            {
                Console.WriteLine();
                return null;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (chars.Count > 0)
                {
                    chars.RemoveAt(chars.Count - 1);
                    Console.Write("\b \b");
                }

                continue;
            }

            if (!char.IsControl(key.KeyChar))
            {
                chars.Add(key.KeyChar);
                Console.Write('*');
            }
        }

        return new string(chars.ToArray());
    }

    private sealed record RotatedSecretUpdate(
        Guid SecretId,
        byte[] ExpectedVersion,
        byte[] Ciphertext,
        byte[] Nonce,
        byte[] EncryptedDek,
        string ReaderSid,
        string ModifiedBy,
        DateTime ModifiedAt);

    private sealed class RotationConflictException : Exception
    {
        public RotationConflictException(string message)
            : base(message)
        {
        }
    }
}
