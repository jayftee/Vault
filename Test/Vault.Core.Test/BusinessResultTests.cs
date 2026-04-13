using System.Reflection;

using Vault.Core.Models;

namespace Vault.Core.Test;

public class UnitTest1
{
    [Fact]
    public void BusinessResult_Success_HasValue_AndNoError()
    {
        var result = BusinessResult<string>.Success("ok");

        Assert.True(result.IsSuccess);
        Assert.Equal("ok", result.Value);
        Assert.Null(result.ErrorInfo);
        Assert.Null(result.Error);
        Assert.Null(result.Details);
        Assert.Null(result.StatusCode);
    }

    [Fact]
    public void BusinessResult_Failure_WithBusinessError_HasErrorShape()
    {
        var error = new BusinessError("secret.not_found", "Secret not found", 404, "not visible to caller");

        var result = BusinessResult<string>.Failure(error);

        Assert.False(result.IsSuccess);
        Assert.Null(result.Value);
        Assert.NotNull(result.ErrorInfo);
        Assert.Equal("secret.not_found", result.ErrorInfo!.Code);
        Assert.Equal("Secret not found", result.Error);
        Assert.Equal("not visible to caller", result.Details);
        Assert.Equal(404, result.StatusCode);
    }

    [Fact]
    public void BusinessResult_Failure_WithConvenienceOverload_SetsDefaults()
    {
        var result = BusinessResult<string>.Failure("Conflict", 409, "ETag mismatch");

        Assert.False(result.IsSuccess);
        Assert.NotNull(result.ErrorInfo);
        Assert.Equal("business.error", result.ErrorInfo!.Code);
        Assert.Equal("Conflict", result.ErrorInfo.Message);
        Assert.Equal(409, result.ErrorInfo.StatusCode);
        Assert.Equal("ETag mismatch", result.ErrorInfo.Details);
    }

    [Fact]
    public void BusinessResult_Failure_WithCodeOverload_SetsStableCode()
    {
        var result = BusinessResult<string>.Failure("concurrency.etag_mismatch", "Concurrency conflict", 409, "If-Match mismatch");

        Assert.False(result.IsSuccess);
        Assert.NotNull(result.ErrorInfo);
        Assert.Equal("concurrency.etag_mismatch", result.ErrorInfo!.Code);
        Assert.Equal("Concurrency conflict", result.Error);
        Assert.Equal(409, result.StatusCode);
    }

    [Fact]
    public void BusinessResult_RejectsInvalidState_SuccessWithError()
    {
        var ex = Assert.Throws<TargetInvocationException>(() =>
            typeof(BusinessResult<string>)
                .GetConstructors(System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
                .Single()
                .Invoke([true, "ok", new BusinessError("x", "y", 400, null)]));

        Assert.NotNull(ex.InnerException);
        Assert.IsType<ArgumentException>(ex.InnerException);
        Assert.Contains("Successful results cannot have an error", ex.InnerException.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void RequestContext_Empty_HasSafeDefaults()
    {
        var context = RequestContext.Empty;

        Assert.Equal("unknown", context.CallerIdentity);
        Assert.Equal(string.Empty, context.CallerSid);
        Assert.Empty(context.CallerGroupSids);
        Assert.Equal("v1", context.ApiVersion);
    }
}
