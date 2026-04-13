using System.Security.Claims;
using System.Text.Encodings.Web;

using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Vault.RestApi.Test;

/// <summary>
/// Test-only authentication handler that manufactures a <see cref="ClaimsPrincipal"/>
/// from a <see cref="WindowsUserContext"/> registered in DI.
/// It sets the authentication type to "Negotiate" so that <see cref="Handlers.RequestContextMapper"/>
/// reads the claims exactly as it would with real Windows Integrated Authentication.
/// </summary>
internal sealed class WindowsTestAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly WindowsUserContext _user;

    public WindowsTestAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        WindowsUserContext user)
        : base(options, logger, encoder)
    {
        _user = user;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, _user.Name),
            new(ClaimTypes.PrimarySid, _user.Sid),
        };

        foreach (var groupSid in _user.GroupSids)
            claims.Add(new Claim(ClaimTypes.GroupSid, groupSid));

        // Use "Negotiate" as the authenticationType so Identity.IsAuthenticated == true,
        // matching what ASP.NET Core sets when IIS negotiates NTLM/Kerberos.
        var identity = new ClaimsIdentity(claims, authenticationType: "Negotiate");
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name);
        return Task.FromResult(AuthenticateResult.Success(ticket));
    }
}
