using Vault.Core.Models;
using Vault.Core.Services;

namespace Vault.Core.Test;

public class AuthorizationServiceTests
{
    private const string ContributorSid = "S-1-5-32-501";
    private const string ReaderSid = "S-1-5-32-502";

    // ─── Contributor ──────────────────────────────────────────────────────────

    [Fact]
    public void CanManageSecret_WhenCallerIsContributor_ReturnsTrue()
    {
        var service = CreateService();
        var context = CreateContext(callerGroupSids: [ContributorSid]);

        var allowed = service.CanManageSecret(context, ContributorSid);

        Assert.True(allowed);
    }

    [Fact]
    public void CanReadSecret_WhenCallerIsContributor_ReturnsTrue()
    {
        var service = CreateService();
        var context = CreateContext(callerGroupSids: [ContributorSid]);

        var allowed = service.CanReadSecret(context, ContributorSid, ReaderSid);

        Assert.True(allowed);
    }

    [Fact]
    public void CanManageSecret_WhenCallerMatchesContributorSidAsPrimarySid_ReturnsTrue()
    {
        var service = CreateService();
        var context = CreateContext(callerSid: ContributorSid);

        var allowed = service.CanManageSecret(context, ContributorSid);

        Assert.True(allowed);
    }

    [Fact]
    public void CanReadSecret_WhenCallerMatchesContributorSidAsPrimarySid_ReturnsTrue()
    {
        var service = CreateService();
        var context = CreateContext(callerSid: ContributorSid);

        var allowed = service.CanReadSecret(context, ContributorSid, ReaderSid);

        Assert.True(allowed);
    }

    // ─── Reader ───────────────────────────────────────────────────────────────

    [Fact]
    public void CanReadSecret_WhenCallerMatchesReaderSidGroup_ReturnsTrue()
    {
        var service = CreateService();
        var context = CreateContext(callerGroupSids: [ReaderSid]);

        var allowed = service.CanReadSecret(context, ContributorSid, ReaderSid);

        Assert.True(allowed);
    }

    [Fact]
    public void CanReadSecret_WhenCallerMatchesReaderSidAsPrimarySid_ReturnsTrue()
    {
        var service = CreateService();
        var context = CreateContext(callerSid: ReaderSid);

        var allowed = service.CanReadSecret(context, ContributorSid, ReaderSid);

        Assert.True(allowed);
    }

    [Fact]
    public void CanManageSecret_WhenCallerMatchesReaderSidOnly_ReturnsFalse()
    {
        var service = CreateService();
        var context = CreateContext(callerGroupSids: [ReaderSid]);

        var allowed = service.CanManageSecret(context, ContributorSid);

        Assert.False(allowed);
    }

    // ─── No match ─────────────────────────────────────────────────────────────

    [Fact]
    public void CanReadSecret_WhenNoMatch_ReturnsFalse()
    {
        var service = CreateService();
        var context = CreateContext();

        var allowed = service.CanReadSecret(context, ContributorSid, ReaderSid);

        Assert.False(allowed);
    }

    [Fact]
    public void CanManageSecret_WhenCallerHasNoMatchingGroup_ReturnsFalse()
    {
        var service = CreateService();
        var context = CreateContext(callerGroupSids: ["S-1-5-32-999"]);

        var allowed = service.CanManageSecret(context, ContributorSid);

        Assert.False(allowed);
    }

    // ─── Edge cases ───────────────────────────────────────────────────────────

    [Fact]
    public void CanReadSecret_WhenReaderSidIsNull_ReturnsFalse()
    {
        var service = CreateService();
        var context = CreateContext();

        var allowed = service.CanReadSecret(context, ContributorSid, readerSid: null);

        Assert.False(allowed);
    }

    [Fact]
    public void CanReadSecret_WhenReaderSidIsWhiteSpace_ReturnsFalse()
    {
        var service = CreateService();
        var context = CreateContext();

        var allowed = service.CanReadSecret(context, ContributorSid, readerSid: " ");

        Assert.False(allowed);
    }

    private static AuthorizationService CreateService() => new(new IdentityContextService(new ActiveDirectoryService()));

    private static RequestContext CreateContext(string? callerSid = null, IReadOnlyList<string>? callerGroupSids = null)
        => new(
            CallerIdentity: "user@contoso.local",
            CallerSid: callerSid ?? "S-1-5-32-999",
            CallerGroupSids: callerGroupSids ?? Array.Empty<string>(),
            CorrelationId: "corr-authz",
            RemoteIp: "127.0.0.1",
            ApiVersion: "v1");
}
