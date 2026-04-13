using Vault.Core.Services;

namespace Vault.Core.Test;

public class ActiveDirectoryServiceTests
{
    [Fact]
    public void TryNormalizeSid_WithValidSid_ReturnsNormalizedUppercaseSid()
    {
        var service = new ActiveDirectoryService();

        var success = service.TryNormalizeSid(" s-1-5-32-545 ", out var normalizedSid, out var error);

        Assert.True(success);
        Assert.Equal("S-1-5-32-545", normalizedSid);
        Assert.Null(error);
    }

    [Fact]
    public void TryNormalizeSid_WithEmptySid_ReturnsFalseAndError()
    {
        var service = new ActiveDirectoryService();

        var success = service.TryNormalizeSid(" ", out var normalizedSid, out var error);

        Assert.False(success);
        Assert.Equal(string.Empty, normalizedSid);
        Assert.Equal("SID cannot be empty.", error);
    }

    [Theory]
    [InlineData("abc")]
    [InlineData("S-1")]
    [InlineData("S-1-5-foo")]
    [InlineData("S-1-5--32-545")]
    public void TryNormalizeSid_WithInvalidFormat_ReturnsFalseAndError(string sid)
    {
        var service = new ActiveDirectoryService();

        var success = service.TryNormalizeSid(sid, out var normalizedSid, out var error);

        Assert.False(success);
        Assert.Equal(string.Empty, normalizedSid);
        Assert.NotNull(error);
        Assert.Contains("Invalid SID format", error, StringComparison.Ordinal);
    }
}
