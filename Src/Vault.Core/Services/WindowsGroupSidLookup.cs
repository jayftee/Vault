using System.Security.Principal;

using Vault.Core.Contracts;

namespace Vault.Core.Services;

public sealed class WindowsGroupSidLookup : IGroupSidLookup
{
    public bool TryResolveSid(string groupName, out string sid, out string? error)
    {
        sid = string.Empty;
        error = null;

        if (string.IsNullOrWhiteSpace(groupName))
        {
            error = "Reader group name cannot be empty.";
            return false;
        }

        try
        {
            var account = new NTAccount(groupName.Trim());
            var securityIdentifier = (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
            sid = securityIdentifier.Value;
            return true;
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException or PlatformNotSupportedException)
        {
            error = $"Unable to resolve reader group '{groupName}' to SID.";
            return false;
        }
    }
}
