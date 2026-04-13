using Vault.Core.Contracts;
using Vault.Core.Services;

namespace Vault.Core.Test;

public class ReaderGroupResolverTests
{
    [Fact]
    public void Resolve_WithEmptyReaderGroup_ReturnsSuccessWithNullSid()
    {
        var resolver = new ReaderGroupResolver(new ActiveDirectoryService(), new FakeGroupSidLookup());

        var result = resolver.Resolve(" ");

        Assert.True(result.IsSuccess);
        Assert.Null(result.ReaderSid);
        Assert.Null(result.Error);
    }

    [Fact]
    public void Resolve_WithSidInput_ReturnsNormalizedSid()
    {
        var resolver = new ReaderGroupResolver(new ActiveDirectoryService(), new FakeGroupSidLookup());

        var result = resolver.Resolve(" s-1-5-32-545 ");

        Assert.True(result.IsSuccess);
        Assert.Equal("S-1-5-32-545", result.ReaderSid);
    }

    [Fact]
    public void Resolve_WithGroupName_ResolvesToSid()
    {
        var lookup = new FakeGroupSidLookup
        {
            ResolveResult = (true, "s-1-5-32-544", null),
        };

        var resolver = new ReaderGroupResolver(new ActiveDirectoryService(), lookup);
        var result = resolver.Resolve("Contoso\\Readers");

        Assert.True(result.IsSuccess);
        Assert.Equal("S-1-5-32-544", result.ReaderSid);
    }

    [Fact]
    public void Resolve_WithUnknownGroup_ReturnsFailure()
    {
        var lookup = new FakeGroupSidLookup
        {
            ResolveResult = (false, string.Empty, "Not found"),
        };

        var resolver = new ReaderGroupResolver(new ActiveDirectoryService(), lookup);
        var result = resolver.Resolve("Contoso\\Unknown");

        Assert.False(result.IsSuccess);
        Assert.Null(result.ReaderSid);
        Assert.Equal("Not found", result.Error);
    }

    [Fact]
    public void Resolve_WhenGroupNameResolvesToInvalidSid_ReturnsFailure()
    {
        var lookup = new FakeGroupSidLookup
        {
            ResolveResult = (true, "not-a-valid-sid", null),
        };

        var resolver = new ReaderGroupResolver(new ActiveDirectoryService(), lookup);
        var result = resolver.Resolve("Contoso\\Readers");

        Assert.False(result.IsSuccess);
        Assert.Null(result.ReaderSid);
        Assert.Contains("Invalid SID", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class FakeGroupSidLookup : IGroupSidLookup
    {
        public (bool Success, string Sid, string? Error) ResolveResult { get; set; } = (false, string.Empty, "Unable to resolve");

        public bool TryResolveSid(string groupName, out string sid, out string? error)
        {
            sid = ResolveResult.Sid;
            error = ResolveResult.Error;
            return ResolveResult.Success;
        }
    }
}
