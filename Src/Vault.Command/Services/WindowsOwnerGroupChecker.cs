// <copyright file="WindowsOwnerGroupChecker.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security.Principal;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Vault.Command.Services;

/// <summary>
/// Checks group membership using the current Windows identity and <see cref="WindowsPrincipal"/>.
/// </summary>
public sealed class WindowsOwnerGroupChecker : IOwnerGroupChecker
{
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger<WindowsOwnerGroupChecker> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="WindowsOwnerGroupChecker"/> class.
    /// </summary>
    /// <param name="loggerFactory">Logger factory.</param>
    public WindowsOwnerGroupChecker(ILoggerFactory? loggerFactory = null)
    {
        _loggerFactory = loggerFactory ?? NullLoggerFactory.Instance;
        _logger = _loggerFactory.CreateLogger<WindowsOwnerGroupChecker>();
    }

    /// <inheritdoc/>
    public bool IsCurrentUserMember(string groupSid)
    {
        if (string.IsNullOrWhiteSpace(groupSid))
        {
            _logger.LogError(
                "Group membership check skipped: {GroupSid} is null or empty. " +
                "The vault record may be corrupt. Denying access.",
                groupSid);

            return false;
        }

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            var sid = new SecurityIdentifier(groupSid);
            var isMember = principal.IsInRole(sid);

            _logger.LogDebug(
                "Group membership check for SID {GroupSid}: {Result} (user: {User}).",
                groupSid,
                isMember ? "member" : "not a member",
                identity.Name);

            return isMember;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to check group membership for SID {GroupSid}.", groupSid);

            return false;
        }
    }
}
