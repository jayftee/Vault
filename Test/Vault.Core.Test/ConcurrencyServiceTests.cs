using System.Text;

using Vault.Core.Services;

namespace Vault.Core.Test;

public class ConcurrencyServiceTests
{
    [Fact]
    public void TryParseVersion_WithValidWeakEtag_ReturnsVersion()
    {
        var service = new ConcurrencyService();
        var expectedVersion = Encoding.UTF8.GetBytes("secret-1");
        var etag = service.CreateWeakEtag(expectedVersion);

        var success = service.TryParseVersion(etag, out var version);

        Assert.True(success);
        Assert.Equal(expectedVersion, version);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("W/invalid")]
    [InlineData("W/\"not-base64!\"")]
    [InlineData("\"\"")]
    public void TryParseVersion_WithInvalidEtag_ReturnsFalse(string etag)
    {
        var service = new ConcurrencyService();

        var success = service.TryParseVersion(etag, out var version);

        Assert.False(success);
        Assert.Empty(version);
    }

    [Fact]
    public void IsMatch_WithMatchingIfMatch_ReturnsTrue()
    {
        var service = new ConcurrencyService();
        var currentVersion = Encoding.UTF8.GetBytes("rowversion-1");
        var ifMatch = service.CreateWeakEtag(currentVersion);

        var matches = service.IsMatch(ifMatch, currentVersion);

        Assert.True(matches);
    }

    [Fact]
    public void IsMatch_WithDifferentVersion_ReturnsFalse()
    {
        var service = new ConcurrencyService();
        var currentVersion = Encoding.UTF8.GetBytes("rowversion-1");
        var differentVersion = Encoding.UTF8.GetBytes("rowversion-2");
        var ifMatch = service.CreateWeakEtag(differentVersion);

        var matches = service.IsMatch(ifMatch, currentVersion);

        Assert.False(matches);
    }

    [Fact]
    public void IsMatch_WithMalformedEtag_ReturnsFalse()
    {
        var service = new ConcurrencyService();
        var currentVersion = Encoding.UTF8.GetBytes("rowversion-1");

        var matches = service.IsMatch("not-an-etag", currentVersion);

        Assert.False(matches);
    }
}
