
using Microsoft.AspNetCore.Http;
using Vault.RestApi.Handlers;

namespace Vault.RestApi.Test;

public class ResultMapperTests
{
    // Helpers — all ASP.NET HttpResult types implement IStatusCodeHttpResult
    private static int StatusOf(IResult result)
    {
        var r = Assert.IsAssignableFrom<IStatusCodeHttpResult>(result);
        return r.StatusCode ?? 0;
    }

    [Fact]
    public void MapFailure_400_ReturnsBadRequest()
    {
        var result = ResultMapper.MapFailure("Invalid request", null, StatusCodes.Status400BadRequest);

        Assert.Equal(StatusCodes.Status400BadRequest, StatusOf(result));
    }

    [Fact]
    public void MapFailure_401_ReturnsUnauthorized()
    {
        var result = ResultMapper.MapFailure("Auth required", null, StatusCodes.Status401Unauthorized);

        Assert.Equal(StatusCodes.Status401Unauthorized, StatusOf(result));
    }

    [Fact]
    public void MapFailure_403_ReturnsForbidden()
    {
        var result = ResultMapper.MapFailure("Denied", null, StatusCodes.Status403Forbidden);

        Assert.Equal(StatusCodes.Status403Forbidden, StatusOf(result));
    }

    [Fact]
    public void MapFailure_404_ReturnsNotFound()
    {
        var result = ResultMapper.MapFailure("Not found", null, StatusCodes.Status404NotFound);

        Assert.Equal(StatusCodes.Status404NotFound, StatusOf(result));
    }

    [Fact]
    public void MapFailure_409_ReturnsConflict()
    {
        var result = ResultMapper.MapFailure("Conflict", "ETag mismatch", StatusCodes.Status409Conflict);

        Assert.Equal(StatusCodes.Status409Conflict, StatusOf(result));
    }

    [Fact]
    public void MapFailure_500_ReturnsInternalServerError()
    {
        var result = ResultMapper.MapFailure("boom", null, StatusCodes.Status500InternalServerError);

        Assert.Equal(StatusCodes.Status500InternalServerError, StatusOf(result));
    }

    [Fact]
    public void MapFailure_NullStatusCode_DefaultsTo500()
    {
        var result = ResultMapper.MapFailure(null, null, null);

        Assert.Equal(StatusCodes.Status500InternalServerError, StatusOf(result));
    }

    [Fact]
    public void MapFailure_UnknownStatusCode_DefaultsTo500()
    {
        var result = ResultMapper.MapFailure("custom", null, 422);

        Assert.Equal(StatusCodes.Status500InternalServerError, StatusOf(result));
    }

    [Fact]
    public void MapFailure_NullError_DoesNotThrow()
    {
        var result = ResultMapper.MapFailure(null, null, StatusCodes.Status404NotFound);

        Assert.NotNull(result);
        Assert.Equal(StatusCodes.Status404NotFound, StatusOf(result));
    }
}
