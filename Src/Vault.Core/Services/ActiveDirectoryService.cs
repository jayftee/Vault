// <copyright file="ActiveDirectoryService.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Text.RegularExpressions;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Vault.Core.Contracts;

namespace Vault.Core.Services;

/// <summary>
/// Active Directory related services.
/// </summary>
public sealed class ActiveDirectoryService : IActiveDirectoryService
{
    private static readonly Regex SidRegex = new("^S-\\d-\\d+(-\\d+)+$", RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<ActiveDirectoryService> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="ActiveDirectoryService"/> class.
    /// </summary>
    /// <param name="loggerFactory">Logger factory.</param>
    public ActiveDirectoryService(ILoggerFactory? loggerFactory = null)
    {
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<ActiveDirectoryService>();

        _logger.LogDebug("{ActiveDirectoryService} initialized.", nameof(ActiveDirectoryService));
    }

    /// <inheritdoc/>
    public bool TryNormalizeSid(string sid, out string normalizedSid, out string? error)
    {
        _logger.LogDebug("{Method}: sid: {Sid}", nameof(TryNormalizeSid), sid);

        normalizedSid = string.Empty;
        error = null;

        if (string.IsNullOrWhiteSpace(sid))
        {
            error = "SID cannot be empty.";
            _logger.LogWarning("{Method}: SID validation failed: {Error}", nameof(TryNormalizeSid), error);

            return false;
        }

        var trimmed = sid.Trim();

        if (!SidRegex.IsMatch(trimmed))
        {
            error = $"Invalid SID format: {sid}";
            _logger.LogWarning("{Method}: SID validation failed: {Error}", nameof(TryNormalizeSid), error);

            return false;
        }

        normalizedSid = trimmed.ToUpperInvariant();

        return true;
    }
}
