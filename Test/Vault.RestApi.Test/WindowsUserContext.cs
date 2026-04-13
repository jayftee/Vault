namespace Vault.RestApi.Test;

/// <summary>
/// Describes the simulated Windows user injected by <see cref="WindowsTestAuthHandler"/>
/// during in-process tests. Mirrors the three values that
/// <see cref="Handlers.RequestContextMapper"/> reads from the NTLM/Kerberos token:
/// the account name, the user SID, and the group SIDs.
/// </summary>
/// <param name="Name">DOMAIN\username, e.g. "CORP\alice".</param>
/// <param name="Sid">The user's personal SID, e.g. "S-1-5-21-…-1001".</param>
/// <param name="GroupSids">The AD group SIDs the user is a member of.</param>
internal record WindowsUserContext(string Name, string Sid, string[] GroupSids);
