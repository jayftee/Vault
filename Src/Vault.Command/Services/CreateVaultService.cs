// <copyright file="CreateVaultService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Principal;
using System.Text.RegularExpressions;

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
/// Creates a vault and active vault key.
/// </summary>
public sealed class CreateVaultService : ICreateVaultService
{
    // Azure Key Vault naming rules: 3-24 chars, letters/digits/hyphens, starts with letter,
    // ends with letter or digit, no consecutive hyphens.
    private const int MinVaultNameLength = 3;
    private const int MaxVaultNameLength = 24;
    private const int MaxVaultUsageLength = 256;
    private static readonly Regex VaultNameRegex =
        new(@"^[a-zA-Z][a-zA-Z0-9-]*[a-zA-Z0-9]$", RegexOptions.Compiled);

    private readonly ICertificateManager _certificateManager;
    private readonly IVaultRepository _vaultRepository;
    private readonly IVaultKeyRepository _vaultKeyRepository;
    private readonly ITransactionCoordinator _transactionCoordinator;
    private readonly IAuditSink _auditSink;
    private readonly IRequestCorrelation _correlation;
    private readonly string? _privateKeyGrantIdentity;
    private readonly Func<string, string?> _maskedLineReader;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<CreateVaultService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CreateVaultService"/> class.
    /// </summary>
    /// <param name="certificateManager">Certificate manager.</param>
    /// <param name="vaultRepository">Vault repository.</param>
    /// <param name="vaultKeyRepository">Vault key repository.</param>
    /// <param name="transactionCoordinator">Transaction coordinator.</param>
    /// <param name="auditSink">Audit sink.</param>
    /// <param name="correlation">Request correlation.</param>
    /// <param name="cryptoOptions">Crypto options (optional). When provided, <see cref="CryptoServiceOptions.PrivateKeyGrantIdentity"/> is used to grant private key access after certificate installation.</param>
    /// <param name="maskedLineReader">Optional masked input reader used for PFX export password prompts.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public CreateVaultService(
        ICertificateManager certificateManager,
        IVaultRepository vaultRepository,
        IVaultKeyRepository vaultKeyRepository,
        ITransactionCoordinator transactionCoordinator,
        IAuditSink auditSink,
        IRequestCorrelation correlation,
        IOptions<CryptoServiceOptions>? cryptoOptions = null,
        Func<string, string?>? maskedLineReader = null,
        ILoggerFactory? loggerFactory = null)
    {
        _certificateManager = Guard.Against.Null(certificateManager);
        _vaultRepository = Guard.Against.Null(vaultRepository);
        _vaultKeyRepository = Guard.Against.Null(vaultKeyRepository);
        _transactionCoordinator = Guard.Against.Null(transactionCoordinator);
        _auditSink = Guard.Against.Null(auditSink);
        _correlation = Guard.Against.Null(correlation);
        _privateKeyGrantIdentity = cryptoOptions?.Value.PrivateKeyGrantIdentity;
        _maskedLineReader = maskedLineReader ?? ReadMaskedLine;

        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<CreateVaultService>();

        _logger.LogDebug("{CreateVaultService} initialized.", nameof(CreateVaultService));
    }

    /// <inheritdoc/>
    public async Task<int> RunAsync(CreateVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(RunAsync));

        if (dto is null)
        {
            _logger.LogError("{Method}: DTO payload is required.", nameof(RunAsync));
            Console.Error.WriteLine("Error: DTO payload is required.");

            return (int)ExitCodes.ValidationError;
        }

        if (!TryValidateDto(dto, out var validationError, out var normalizedOwnerSid, out var normalizedContributorSid))
        {
            _logger.LogError("Invalid vault argument configuration: {ValidationError}", validationError);
            Console.Error.WriteLine($"Error: {validationError}");

            return (int)ExitCodes.ValidationError;
        }

        var existingVault = await _vaultRepository.GetByNameAsync(dto.VaultName, cancellationToken);

        var identity = WindowsIdentity.GetCurrent();
        var createdBy = identity?.Name ?? Environment.UserName;
        var createdBySid = identity?.User?.Value ?? string.Empty;
        var utcNow = DateTime.UtcNow;

        if (existingVault is not null)
        {
            _logger.LogError(
                "Vault {VaultName} already exists ({VaultId}). Create operation aborted.",
                existingVault.VaultName,
                existingVault.VaultId);
            Console.Error.WriteLine($"Error: Vault '{existingVault.VaultName}' already exists. Create operation aborted.");

            try
            {
                await _auditSink.WriteAsync(
                    new AuditEntry(
                        VaultName: dto.VaultName,
                        SecretName: null,
                        Operation: "vault.create",
                        PerformedBy: createdBy,
                        PerformedBySid: createdBySid,
                        CallerIp: null,
                        Success: false,
                        StatusCode: 409,
                        Details: "Vault already exists.",
                        ApiVersion: CliConstants.ApiVersion,
                        CorrelationId: _correlation.RequestId,
                        PerformedAtUtc: utcNow),
                    cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Audit write failed for vault.create conflict on vault {VaultName}.", dto.VaultName);
            }

            return (int)ExitCodes.Conflict;
        }

        var bindingId = Guid.NewGuid();

        using var certificateResult = _certificateManager.CreateVaultCertificate(new VaultCertificateOptions
        {
            VaultName = dto.VaultName,
            ValidityPeriodDays = 730,
            CertificateBindingId = bindingId,
        });

        var thumbprint = certificateResult.Thumbprint;
        const int keyVersion = 1;

        var vault = new Vault.Data.Models.Vault(
            Guid.NewGuid(),
            dto.VaultName,
            dto.VaultUsage,
            normalizedOwnerSid,
            normalizedContributorSid,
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
            keyVersion,
            true,
            createdBy,
            utcNow,
            createdBy,
            utcNow);

        await _vaultKeyRepository.CreateAsync(newKey, cancellationToken);

        _logger.LogInformation(
            "Created active key for vault {VaultName} with thumbprint {Thumbprint}.",
            vault.VaultName,
            thumbprint);

        // Install the certificate before committing the DB transaction.
        // CreateVaultService does not encrypt secrets, so the store lookup is not
        // needed during the transaction, but installing first keeps the pattern
        // consistent with TestbenchVaultService and avoids an unusable vault when
        // InstallCertificate fails after a successful commit.
        // If the commit subsequently fails, the certificate is removed in the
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

        var exportPerformed = false;

        if (!string.IsNullOrWhiteSpace(dto.ExportPath))
        {
            var password = _maskedLineReader("Enter PFX export password: ");
            var confirmPassword = _maskedLineReader("Confirm PFX export password: ");

            if (string.IsNullOrEmpty(password) || !string.Equals(password, confirmPassword, StringComparison.Ordinal))
            {
                Console.WriteLine("Vault created. Certificate export skipped by operator.");
            }
            else
            {
                _certificateManager.ExportCertificateToPfx(thumbprint, dto.ExportPath, password);
                exportPerformed = true;
                Console.WriteLine($"Certificate exported to: {dto.ExportPath}");
            }
        }

        string? auditDetails = null;
        if (exportPerformed)
        {
            auditDetails =
                $"PfxExportPerformed=True; ExportPath={dto.ExportPath}; " +
                $"ExportPerformedBy={createdBy}; ExportPerformedBySid={createdBySid}";
        }

        try
        {
            await _auditSink.WriteAsync(
                new AuditEntry(
                    VaultName: vault.VaultName,
                    SecretName: null,
                    Operation: "vault.create",
                    PerformedBy: createdBy,
                    PerformedBySid: createdBySid,
                    CallerIp: null,
                    Success: true,
                    StatusCode: 201,
                    Details: auditDetails,
                    ApiVersion: CliConstants.ApiVersion,
                    CorrelationId: _correlation.RequestId,
                    PerformedAtUtc: utcNow),
                cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Audit write failed for vault.create on vault {VaultName}. The vault was created successfully.", vault.VaultName);
        }

        Console.WriteLine("New Vault Created:");
        Console.WriteLine();
        Console.WriteLine("--- VAULT ---");
        Console.WriteLine($"VaultId: [{vault.VaultId}]");
        Console.WriteLine($"VaultName: [{vault.VaultName}]");
        Console.WriteLine($"VaultUsage: [{vault.VaultUsage}]");
        Console.WriteLine($"OwnerSid: [{vault.OwnerSid}]");
        Console.WriteLine($"ContributorSid: [{vault.ContributorSid}]");
        Console.WriteLine();
        Console.WriteLine("--- VaultKey ---");
        Console.WriteLine($"VaultId: [{newKey.VaultId}]");
        Console.WriteLine($"Thumbprint: [{newKey.Thumbprint}]");
        Console.WriteLine($"BindingId: [{bindingId}]");

        return (int)ExitCodes.Success;
    }

    private bool TryValidateDto(
        CreateVaultDto dto,
        out string validationError,
        out string normalizedOwnerSid,
        out string normalizedContributorSid)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(TryValidateDto));

        normalizedOwnerSid = string.Empty;
        normalizedContributorSid = string.Empty;

        if (string.IsNullOrWhiteSpace(dto.VaultName))
        {
            validationError = "VaultName is required.";

            return false;
        }

        if (dto.VaultName.Length < MinVaultNameLength || dto.VaultName.Length > MaxVaultNameLength)
        {
            validationError = $"VaultName must be between {MinVaultNameLength} and {MaxVaultNameLength} characters.";

            return false;
        }

        if (dto.VaultName.Contains("--", StringComparison.Ordinal))
        {
            validationError = "VaultName must not contain consecutive hyphens.";

            return false;
        }

        if (!VaultNameRegex.IsMatch(dto.VaultName))
        {
            validationError = "VaultName must start with a letter, end with a letter or digit, and contain only letters, digits, and hyphens.";

            return false;
        }

        if (string.IsNullOrWhiteSpace(dto.VaultUsage))
        {
            validationError = "VaultUsage is required.";

            return false;
        }

        if (dto.VaultUsage.Length > MaxVaultUsageLength)
        {
            validationError = $"VaultUsage must not exceed {MaxVaultUsageLength} characters.";

            return false;
        }

        if (string.IsNullOrWhiteSpace(dto.OwnerSid))
        {
            validationError = "OwnerSid is required.";

            return false;
        }

        if (string.IsNullOrWhiteSpace(dto.ContributorSid))
        {
            validationError = "ContributorSid is required.";

            return false;
        }

        normalizedOwnerSid = dto.OwnerSid;
        normalizedContributorSid = dto.ContributorSid;
        validationError = string.Empty;

        return true;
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
}
