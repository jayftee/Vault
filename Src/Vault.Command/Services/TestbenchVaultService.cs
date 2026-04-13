// <copyright file="TestbenchVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Principal;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.Common.Correlation;
using Vault.Core.Contracts;
using Vault.Core.Contracts.Cqrs;
using Vault.Core.Models.Cqrs;
using Vault.Crypto.Dtos;
using Vault.Crypto.Interfaces;
using Vault.Crypto.Models;
using Vault.Data.Interfaces;
using Vault.Data.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Creates a vault with a real installed certificate and seeds it with 100 benchmark secrets.
/// </summary>
public sealed class TestbenchVaultService : ITestbenchVaultService
{
    /// <summary>The number of benchmark secrets to seed.</summary>
    public const int SecretCount = 100;

    private readonly ICertificateManager _certificateManager;
    private readonly IVaultRepository _vaultRepository;
    private readonly IVaultKeyRepository _vaultKeyRepository;
    private readonly ISecretRepository _secretRepository;
    private readonly ISecretCryptoService _secretCryptoService;
    private readonly ITransactionCoordinator _transactionCoordinator;
    private readonly IAuditSink _auditSink;
    private readonly IRequestCorrelation _correlation;
    private readonly string? _privateKeyGrantIdentity;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<TestbenchVaultService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="TestbenchVaultService"/> class.
    /// </summary>
    /// <param name="certificateManager">Certificate manager.</param>
    /// <param name="vaultRepository">Vault repository.</param>
    /// <param name="vaultKeyRepository">Vault key repository.</param>
    /// <param name="secretRepository">Secret repository.</param>
    /// <param name="secretCryptoService">Secret crypto service.</param>
    /// <param name="transactionCoordinator">Transaction coordinator.</param>
    /// <param name="auditSink">Audit sink.</param>
    /// <param name="correlation">Request correlation.</param>
    /// <param name="cryptoOptions">Crypto options (optional). When provided, <see cref="CryptoServiceOptions.PrivateKeyGrantIdentity"/> is used to grant private key access after certificate installation.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public TestbenchVaultService(
        ICertificateManager certificateManager,
        IVaultRepository vaultRepository,
        IVaultKeyRepository vaultKeyRepository,
        ISecretRepository secretRepository,
        ISecretCryptoService secretCryptoService,
        ITransactionCoordinator transactionCoordinator,
        IAuditSink auditSink,
        IRequestCorrelation correlation,
        IOptions<CryptoServiceOptions>? cryptoOptions = null,
        ILoggerFactory? loggerFactory = null)
    {
        _certificateManager = Guard.Against.Null(certificateManager);
        _vaultRepository = Guard.Against.Null(vaultRepository);
        _vaultKeyRepository = Guard.Against.Null(vaultKeyRepository);
        _secretRepository = Guard.Against.Null(secretRepository);
        _secretCryptoService = Guard.Against.Null(secretCryptoService);
        _transactionCoordinator = Guard.Against.Null(transactionCoordinator);
        _auditSink = Guard.Against.Null(auditSink);
        _correlation = Guard.Against.Null(correlation);
        _privateKeyGrantIdentity = cryptoOptions?.Value.PrivateKeyGrantIdentity;

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<TestbenchVaultService>();

        _logger.LogDebug("{TestbenchVaultService} initialized.", nameof(TestbenchVaultService));
    }

    /// <inheritdoc/>
    public async Task<int> RunAsync(TestbenchVaultDto dto, CancellationToken cancellationToken)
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
            Console.Error.WriteLine("Error: VaultName is required.");

            return (int)ExitCodes.ValidationError;
        }

        if (string.IsNullOrWhiteSpace(dto.OwnerSid))
        {
            _logger.LogError("{Method}: OwnerSid is required.", nameof(RunAsync));
            Console.Error.WriteLine("Error: OwnerSid is required.");

            return (int)ExitCodes.ValidationError;
        }

        if (string.IsNullOrWhiteSpace(dto.ContributorSid))
        {
            _logger.LogError("{Method}: ContributorSid is required.", nameof(RunAsync));
            Console.Error.WriteLine("Error: ContributorSid is required.");

            return (int)ExitCodes.ValidationError;
        }

        if (string.IsNullOrWhiteSpace(dto.ReaderSid))
        {
            _logger.LogError("{Method}: ReaderSid is required.", nameof(RunAsync));
            Console.Error.WriteLine("Error: ReaderSid is required.");

            return (int)ExitCodes.ValidationError;
        }

        var existingVault = await _vaultRepository.GetByNameAsync(dto.VaultName, cancellationToken);

        if (existingVault is not null)
        {
            _logger.LogError(
                "Vault {VaultName} already exists ({VaultId}). Testbench operation aborted.",
                existingVault.VaultName,
                existingVault.VaultId);
            Console.Error.WriteLine($"Error: Vault '{existingVault.VaultName}' already exists. Testbench operation aborted.");

            return (int)ExitCodes.Conflict;
        }

        var identity = WindowsIdentity.GetCurrent();
        var createdBy = identity?.Name ?? Environment.UserName;
        var createdBySid = identity?.User?.Value ?? string.Empty;
        var bindingId = Guid.NewGuid();

        using var certificateResult = _certificateManager.CreateVaultCertificate(new VaultCertificateOptions
        {
            VaultName = dto.VaultName,
            ValidityPeriodDays = 730,
            CertificateBindingId = bindingId,
        });

        var thumbprint = certificateResult.Thumbprint;

        var utcNow = DateTime.UtcNow;

        var vault = new Vault.Data.Models.Vault(
            Guid.NewGuid(),
            dto.VaultName,
            "Testbench vault",
            dto.OwnerSid,
            dto.ContributorSid,
            false,
            createdBy,
            utcNow,
            createdBy,
            utcNow);

        await using var tx = await _transactionCoordinator.BeginAsync(cancellationToken);

        await _vaultRepository.CreateAsync(vault, cancellationToken);

        _logger.LogInformation("Created vault {VaultName} ({VaultId}).", vault.VaultName, vault.VaultId);

        var newKey = new VaultKey(
            Guid.NewGuid(),
            vault.VaultId,
            thumbprint,
            bindingId,
            KeyVersion: 1,
            IsActive: true,
            createdBy,
            utcNow,
            createdBy,
            utcNow);

        await _vaultKeyRepository.CreateAsync(newKey, cancellationToken);

        _logger.LogInformation(
            "Created active key for vault {VaultName} with thumbprint {Thumbprint}.",
            vault.VaultName,
            thumbprint);

        // Install the certificate before encrypting secrets so that CryptoService can
        // find it in the Local Machine store during EncryptAsync lookups.
        // If the DB transaction subsequently fails, the certificate is removed in the
        // catch block to prevent orphans in the certificate store.
        var certificateInstalled = false;
        try
        {
            _certificateManager.InstallCertificate(certificateResult.Certificate);
            certificateInstalled = true;
            _logger.LogInformation(
                "Installed certificate for vault {VaultName} with thumbprint {Thumbprint}.",
                vault.VaultName,
                thumbprint);

            Console.WriteLine($"Seeding {SecretCount} benchmark secrets…");

            for (var i = 1; i <= SecretCount; i++)
            {
                var secretName = $"bench-secret-{i:D3}";
                var plaintext = $"benchmark-value-{i:D3}";
                var usage = $"Benchmark secret {i:D3}";

                var encrypted = await _secretCryptoService.EncryptAsync(
                    plaintext, thumbprint, bindingId, cancellationToken);

                var secret = new Secret(
                    SecretId: Guid.NewGuid(),
                    VaultId: vault.VaultId,
                    SecretName: secretName,
                    SecretUsage: usage,
                    Ciphertext: encrypted.Ciphertext,
                    Nonce: encrypted.Nonce,
                    EncryptedDek: encrypted.EncryptedDek,
                    ReaderSid: dto.ReaderSid,
                    IsDeleted: false,
                    Version: [],
                    CreatedBy: createdBy,
                    CreatedAt: utcNow,
                    ModifiedBy: createdBy,
                    ModifiedAt: utcNow);

                await _secretRepository.CreateAsync(secret, cancellationToken);

                _logger.LogDebug("Created secret {SecretName} ({Index}/{Total}).", secretName, i, SecretCount);
            }

            await tx.CommitAsync(cancellationToken);
        }
        catch
        {
            if (certificateInstalled)
            {
                try
                {
                    _certificateManager.RemoveCertificate(thumbprint);
                    _logger.LogWarning(
                        "Removed certificate {Thumbprint} from store after transaction failure for vault {VaultName}.",
                        thumbprint,
                        vault.VaultName);
                }
                catch (Exception cleanupEx)
                {
                    _logger.LogError(
                        cleanupEx,
                        "Failed to remove orphan certificate {Thumbprint} from store. Manual cleanup required.",
                        thumbprint);
                }
            }

            throw;
        }

        // Grant the configured service identity Read access to the private key so
        // that the IIS application pool (or other service account) can use the
        // certificate for decryption. This runs after commit because the ACL grant
        // is idempotent and non-critical — if it fails, the vault is usable by
        // administrators and the ACL can be set manually.
        if (!string.IsNullOrWhiteSpace(_privateKeyGrantIdentity))
        {
            try
            {
                _certificateManager.GrantPrivateKeyAccess(thumbprint, _privateKeyGrantIdentity);
                _logger.LogInformation(
                    "Granted private key Read access for certificate {Thumbprint} to '{Identity}'.",
                    thumbprint,
                    _privateKeyGrantIdentity);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(
                    ex,
                    "Failed to grant private key access for certificate {Thumbprint} to '{Identity}'. Grant access manually.",
                    thumbprint,
                    _privateKeyGrantIdentity);
            }
        }

        try
        {
            await _auditSink.WriteAsync(
                new AuditEntry(
                    VaultName: vault.VaultName,
                    SecretName: null,
                    Operation: "vault.testbench",
                    PerformedBy: createdBy,
                    PerformedBySid: createdBySid,
                    CallerIp: null,
                    Success: true,
                    StatusCode: 201,
                    Details: $"Seeded {SecretCount} benchmark secrets.",
                    ApiVersion: CliConstants.ApiVersion,
                    CorrelationId: _correlation.RequestId,
                    PerformedAtUtc: utcNow),
                cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Audit write failed for vault.testbench on vault {VaultName}. The testbench vault was created successfully.", vault.VaultName);
        }

        Console.WriteLine();
        Console.WriteLine("Testbench Vault Ready:");
        Console.WriteLine();
        Console.WriteLine("--- VAULT ---");
        Console.WriteLine($"VaultId:       [{vault.VaultId}]");
        Console.WriteLine($"VaultName:     [{vault.VaultName}]");
        Console.WriteLine($"OwnerSid:      [{vault.OwnerSid}]");
        Console.WriteLine($"ContributorSid:[{vault.ContributorSid}]");
        Console.WriteLine($"ReaderSid:     [{dto.ReaderSid}]");
        Console.WriteLine();
        Console.WriteLine("--- VaultKey ---");
        Console.WriteLine($"Thumbprint:    [{thumbprint}]");
        Console.WriteLine($"BindingId:     [{bindingId}]");
        Console.WriteLine();
        Console.WriteLine($"--- Secrets: {SecretCount} created (bench-secret-001 … bench-secret-{SecretCount:D3}) ---");

        return (int)ExitCodes.Success;
    }
}
