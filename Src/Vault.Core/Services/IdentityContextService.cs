using Vault.Core.Contracts;
using Vault.Core.Models;

namespace Vault.Core.Services;

public sealed class IdentityContextService(IActiveDirectoryService activeDirectoryService) : IIdentityContextService
{
    public IdentityContext Resolve(RequestContext requestContext)
    {
        ArgumentNullException.ThrowIfNull(requestContext);

        var callerIdentity = string.IsNullOrWhiteSpace(requestContext.CallerIdentity)
            ? "unknown"
            : requestContext.CallerIdentity.Trim();

        var callerSid = TryNormalizeSidOrEmpty(requestContext.CallerSid);

        var callerGroupSids = requestContext.CallerGroupSids
            .Where(groupSid => !string.IsNullOrWhiteSpace(groupSid))
            .Select(TryNormalizeSidOrEmpty)
            .Where(normalizedSid => !string.IsNullOrWhiteSpace(normalizedSid))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        return new IdentityContext(callerIdentity, callerSid, callerGroupSids);
    }

    private string TryNormalizeSidOrEmpty(string sid)
    {
        if (!activeDirectoryService.TryNormalizeSid(sid, out var normalizedSid, out _))
        {
            return string.Empty;
        }

        return normalizedSid;
    }
}
