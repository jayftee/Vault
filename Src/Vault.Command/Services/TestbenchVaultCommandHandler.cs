// <copyright file="TestbenchVaultCommandHandler.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Command.Enums;
using Vault.Command.Models;
using Vault.GuardClauses;

namespace Vault.Command.Services;

/// <summary>
/// Handles the testbench action.
/// </summary>
public sealed class TestbenchVaultCommandHandler : IVaultCommandHandler
{
    private readonly ITestbenchVaultService _testbenchVaultService;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<TestbenchVaultCommandHandler> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="TestbenchVaultCommandHandler"/> class.
    /// </summary>
    /// <param name="testbenchVaultService">Testbench vault service.</param>
    /// <param name="loggerFactory">Logger factory.</param>
    public TestbenchVaultCommandHandler(ITestbenchVaultService testbenchVaultService, ILoggerFactory? loggerFactory = null)
    {
        _testbenchVaultService = Guard.Against.Null(testbenchVaultService);
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<TestbenchVaultCommandHandler>();
    }

    /// <inheritdoc/>
    public string ActionName => "testbench";

    /// <inheritdoc/>
    public Task<int> HandleAsync(IVaultDto dto, CancellationToken cancellationToken)
    {
        _logger.LogDebug("{Method}: dto: [object]", nameof(HandleAsync));

        if (dto is not TestbenchVaultDto testbenchDto)
        {
            return Task.FromResult((int)ExitCodes.ValidationError);
        }

        return _testbenchVaultService.RunAsync(testbenchDto, cancellationToken);
    }
}
