namespace Vault.Core.Models;

public sealed record IdentityContext(
    string CallerIdentity,
    string CallerSid,
    IReadOnlyList<string> CallerGroupSids)
{
    public bool IsInGroup(string groupSid)
    {
        if (string.IsNullOrWhiteSpace(groupSid))
        {
            return false;
        }

        return CallerGroupSids.Contains(groupSid, StringComparer.OrdinalIgnoreCase);
    }
}
