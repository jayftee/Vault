using System.ComponentModel.DataAnnotations;

using Vault.GuardClauses;
using Xunit;

namespace Vault.GuardClauses.Test;

public class GuardAgainstInvalidModelTests
{
    private sealed class TestModel
    {
        [Required]
        [StringLength(5)]
        public string Name { get; set; } = string.Empty;
    }

    private sealed class MultiErrorModel
    {
        [Required]
        public string Name { get; set; } = string.Empty;

        [StringLength(3)]
        public string Code { get; set; } = string.Empty;
    }

    [Fact]
    public void InvalidModel_WithNullModel_ThrowsArgumentNullException()
    {
        TestModel? model = null;

        var ex = Assert.Throws<ArgumentNullException>(() => Guard.Against.InvalidModel(model!, "options"));
        Assert.Equal("options", ex.ParamName);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    public void InvalidModel_WithInvalidParamName_ThrowsArgumentException(string paramName)
    {
        var model = new TestModel { Name = "abc" };

        var ex = Assert.Throws<ArgumentException>(() => Guard.Against.InvalidModel(model, paramName));
        Assert.Equal("parameterName", ex.ParamName);
    }

    [Fact]
    public void InvalidModel_WithInvalidModel_ThrowsArgumentException()
    {
        var model = new TestModel { Name = "toolong" };

        var ex = Assert.Throws<ArgumentException>(() => Guard.Against.InvalidModel(model, "options"));

        Assert.Equal("options", ex.ParamName);
        Assert.Contains("maximum length", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void InvalidModel_WithRequiredViolation_ThrowsArgumentException()
    {
        var model = new TestModel { Name = null! };

        var ex = Assert.Throws<ArgumentException>(() => Guard.Against.InvalidModel(model, "options"));

        Assert.Equal("options", ex.ParamName);
        Assert.Contains("required", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void InvalidModel_WithMultipleValidationFailures_AggregatesMessages()
    {
        var model = new MultiErrorModel
        {
            Name = null!,
            Code = "TOOLONG",
        };

        var ex = Assert.Throws<ArgumentException>(() => Guard.Against.InvalidModel(model, "options"));

        Assert.Equal("options", ex.ParamName);
        Assert.Contains("required", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("maximum length", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(";", ex.Message);
    }

    [Fact]
    public void InvalidModel_WithValidModel_DoesNotThrow()
    {
        var model = new TestModel { Name = "valid" };

        var result = Guard.Against.InvalidModel(model, "options");
        Assert.Same(model, result);
    }
}
