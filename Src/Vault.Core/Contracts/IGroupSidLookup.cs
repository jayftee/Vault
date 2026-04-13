namespace Vault.Core.Contracts;

public interface IGroupSidLookup
{
    bool TryResolveSid(string groupName, out string sid, out string? error);
}
