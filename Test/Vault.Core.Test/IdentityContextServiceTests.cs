using Vault.Core.Models;
using Vault.Core.Services;

namespace Vault.Core.Test;

public class IdentityContextServiceTests
{
    [Fact]
    public void Resolve_NormalizesCallerSidAndGroups_AndDeduplicatesGroups()
    {
        var service = new IdentityContextService(new ActiveDirectoryService());
        var requestContext = new RequestContext(
            " user@contoso.local ",
            " s-1-5-32-545 ",
            ["S-1-5-32-545", " s-1-5-32-545 ", "invalid", " "],
            "corr-1",
            "127.0.0.1",
            "v1");

        var resolved = service.Resolve(requestContext);

        Assert.Equal("user@contoso.local", resolved.CallerIdentity);
        Assert.Equal("S-1-5-32-545", resolved.CallerSid);
        Assert.Single(resolved.CallerGroupSids);
        Assert.Equal("S-1-5-32-545", resolved.CallerGroupSids[0]);
    }

    [Fact]
    public void Resolve_WithMissingIdentityAndInvalidSid_ReturnsSafeDefaults()
    {
        var service = new IdentityContextService(new ActiveDirectoryService());
        var requestContext = new RequestContext(
            " ",
            "not-a-sid",
            [],
            "corr-1",
            null,
            "v1");

        var resolved = service.Resolve(requestContext);

        Assert.Equal("unknown", resolved.CallerIdentity);
        Assert.Equal(string.Empty, resolved.CallerSid);
        Assert.Empty(resolved.CallerGroupSids);
    }

    [Fact]
    public void IdentityContext_IsInGroup_UsesCaseInsensitiveMatch()
    {
        var context = new IdentityContext("user", "S-1-5-32-545", ["S-1-5-32-544"]);

        Assert.True(context.IsInGroup("s-1-5-32-544"));
        Assert.False(context.IsInGroup("S-1-5-32-999"));
    }
}
