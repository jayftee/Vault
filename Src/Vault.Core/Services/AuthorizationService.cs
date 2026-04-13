using Vault.Core.Contracts;
using Vault.Core.Models;

namespace Vault.Core.Services;

/// <summary>
/// Enforces the two-gate access model for the REST API.
/// </summary>
/// <remarks>
/// <para>
/// <b>Contributor:</b> A caller whose primary SID or any group SID matches the vault's
/// Contributor SID has full read, write, delete, and restore access through the REST API.
/// </para>
/// <para>
/// <b>Reader:</b> A caller whose primary SID or any group SID matches a secret's Reader SID
/// may read that one secret only. All mutating operations are denied.
/// </para>
/// <para>
/// <b>Owner SID is not evaluated here.</b> Vault ownership is a CLI-only concern. A caller who
/// holds only the Owner role has no matching SID in either gate and will receive
/// <see langword="false"/> — identical to any other unauthorized caller.
/// </para>
/// </remarks>
public sealed class AuthorizationService(IIdentityContextService identityContextService) : IAuthorizationService
{
    /// <summary>
    /// Returns <see langword="true"/> when the caller's primary SID or any group SID matches
    /// <paramref name="contributorSid"/> or <paramref name="readerSid"/>.
    /// Returns <see langword="false"/> in all other cases, including when
    /// <paramref name="readerSid"/> is <see langword="null"/> or whitespace.
    /// </summary>
    public bool CanReadSecret(RequestContext requestContext, string contributorSid, string? readerSid)
    {
        var identityContext = identityContextService.Resolve(requestContext);

        if (IsContributor(identityContext, contributorSid))
        {
            return true;
        }

        if (IsReader(identityContext, readerSid))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Returns <see langword="true"/> when the caller's primary SID or any group SID matches
    /// <paramref name="contributorSid"/>. Reader-only callers and all other callers return
    /// <see langword="false"/>.
    /// </summary>
    public bool CanManageSecret(RequestContext requestContext, string contributorSid)
    {
        var identityContext = identityContextService.Resolve(requestContext);

        if (IsContributor(identityContext, contributorSid))
        {
            return true;
        }

        return false;
    }

    private static bool IsContributor(IdentityContext identityContext, string contributorSid)
    {
        return identityContext.CallerSid.Equals(contributorSid, StringComparison.OrdinalIgnoreCase)
            || identityContext.IsInGroup(contributorSid);
    }

    private static bool IsReader(IdentityContext identityContext, string? readerSid)
    {
        if (string.IsNullOrWhiteSpace(readerSid))
        {
            return false;
        }

        return identityContext.CallerSid.Equals(readerSid, StringComparison.OrdinalIgnoreCase)
            || identityContext.IsInGroup(readerSid);
    }
}
