// <copyright file="ValidityService.cs" company="Acme">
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
using Vault.Crypto.Interfaces;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Lists validity details for Vault certificates found in LocalMachine\My.
/// </summary>
public sealed class ValidityService : IValidityService
{
    private readonly ICertificateManager _certificateManager;
    private readonly IAuditSink _auditSink;
    private readonly IRequestCorrelation _correlation;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<ValidityService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="ValidityService"/> class.
    /// </summary>
    /// <param name="certificateManager">Certificate manager.</param>
    /// <param name="auditSink">Audit sink.</param>
    /// <param name="correlation">Request correlation.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public ValidityService(
        ICertificateManager certificateManager,
        IAuditSink auditSink,
        IRequestCorrelation correlation,
        ILoggerFactory? loggerFactory = null)
    {
        _certificateManager = Guard.Against.Null(certificateManager);
        _auditSink = Guard.Against.Null(auditSink);
        _correlation = Guard.Against.Null(correlation);
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<ValidityService>();
    }

    /// <inheritdoc/>
    public async Task<int> RunAsync(ValidityDto dto, CancellationToken cancellationToken)
    {
        if (dto is null)
        {
            return (int)ExitCodes.ValidationError;
        }

        // Sort by NotAfter ascending so the cert expiring soonest appears first.
        var certificates = _certificateManager
            .ListVaultCertificates()
            .OrderBy(c => c.NotAfter)
            .ToList();

        if (certificates.Count == 0)
        {
            Console.WriteLine("No Vault certificates found.");
        }
        else
        {
            foreach (var cert in certificates)
            {
                Console.WriteLine($"VaultName: {cert.VaultName} | ExpiresAtUtc: {cert.NotAfter.ToUniversalTime():O}");
            }
        }

        _logger.LogInformation("Listed validity for {Count} Vault certificate(s).", certificates.Count);

        var identity = WindowsIdentity.GetCurrent();
        var performedBy = identity?.Name ?? Environment.UserName;
        var performedBySid = identity?.User?.Value ?? string.Empty;

        try
        {
            await _auditSink.WriteAsync(
                new AuditEntry(
                    VaultName: string.Empty,
                    SecretName: null,
                    Operation: "vault.validity",
                    PerformedBy: performedBy,
                    PerformedBySid: performedBySid,
                    CallerIp: null,
                    Success: true,
                    StatusCode: 200,
                    Details: $"Listed validity for {certificates.Count} certificate(s).",
                    ApiVersion: CliConstants.ApiVersion,
                    CorrelationId: _correlation.RequestId,
                    PerformedAtUtc: DateTime.UtcNow),
                cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Audit write failed for vault.validity.");
        }

        return (int)ExitCodes.Success;
    }
}
