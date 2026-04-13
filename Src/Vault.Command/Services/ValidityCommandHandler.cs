// <copyright file="ValidityCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Handles the validity action.
/// </summary>
public sealed class ValidityCommandHandler : IVaultCommandHandler
{
    private readonly IValidityService _validityService;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<ValidityCommandHandler> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="ValidityCommandHandler"/> class.
    /// </summary>
    /// <param name="validityService">Validity service.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public ValidityCommandHandler(IValidityService validityService, ILoggerFactory? loggerFactory = null)
    {
        _validityService = Guard.Against.Null(validityService);
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<ValidityCommandHandler>();
    }

    /// <inheritdoc/>
    public string ActionName => "validity";

    /// <inheritdoc/>
    public Task<int> HandleAsync(IVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(HandleAsync));

        if (dto is not ValidityDto validityDto)
        {
            return Task.FromResult((int)ExitCodes.ValidationError);
        }

        return _validityService.RunAsync(validityDto, cancellationToken);
    }
}
