// <copyright file="GuardAgainstRelativeOrBarePathTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System;
using System.IO;

using Vault.GuardClauses;
using Xunit;

namespace Vault.GuardClauses.Test;

/// <summary>
/// Tests for <see cref="GuardClauseExtensions.RelativeOrBarePath"/>.
/// VH-015: Verifies that relative paths, bare filenames, and absolute paths containing '..'
/// traversal segments are all rejected.
/// </summary>
public class GuardAgainstRelativeOrBarePathTests
{

    [Theory]
    [InlineData(@"C:\exports\cert.pfx")]
    [InlineData(@"C:\cert.pfx")]
    [InlineData(@"C:\some\deep\nested\path\cert.pfx")]
    [InlineData(@"D:\vault\output\key.pfx")]
    public void RelativeOrBarePath_WithAbsolutePathNoTraversal_ReturnsInput(string path)
    {
        var result = Guard.Against.RelativeOrBarePath(path, nameof(path));

        Assert.Equal(path, result);
    }

    [Fact]
    public void RelativeOrBarePath_WithTempFolderAbsolutePath_ReturnsInput()
    {
        // Path.GetTempPath() is always absolute — representative of real caller usage.
        var path = Path.Combine(Path.GetTempPath(), "cert.pfx");

        var result = Guard.Against.RelativeOrBarePath(path, nameof(path));

        Assert.Equal(path, result);
    }

    [Fact]
    public void RelativeOrBarePath_WithBareFilename_ThrowsArgumentException()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            Guard.Against.RelativeOrBarePath("cert.pfx", "path"));

        Assert.Equal("path", ex.ParamName);
        Assert.Contains("traversal", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(@"exports\cert.pfx", "relative with folder")]
    [InlineData(@".\cert.pfx", "dot-relative")]
    [InlineData(@"../cert.pfx", "parent-relative, forward slash")]
    [InlineData(@"..\cert.pfx", "parent-relative, back slash")]
    [InlineData(@"exports\..\secret.pfx", "relative with traversal")]
    [InlineData(@".\subdir\..\..\..\cert.pfx", "relative multi-traversal")]
    public void RelativeOrBarePath_WithRelativePath_ThrowsArgumentException(string path, string _)
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            Guard.Against.RelativeOrBarePath(path, "path"));

        Assert.Equal("path", ex.ParamName);
        Assert.Contains("traversal", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(@"C:\exports\..\Windows\System32\cert.pfx", "single traversal")]
    [InlineData(@"C:\exports\..\..\cert.pfx", "double traversal")]
    [InlineData(@"C:\a\b\..\c\cert.pfx", "mid-path traversal")]
    public void RelativeOrBarePath_WithAbsolutePathContainingTraversal_ThrowsArgumentException(string path, string _)
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            Guard.Against.RelativeOrBarePath(path, "path"));

        Assert.Equal("path", ex.ParamName);
        Assert.Contains("traversal", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void RelativeOrBarePath_WithNull_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Guard.Against.RelativeOrBarePath(null!, "path"));
    }

    [Fact]
    public void RelativeOrBarePath_WithEmpty_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() =>
            Guard.Against.RelativeOrBarePath(string.Empty, "path"));
    }

    [Fact]
    public void RelativeOrBarePath_WithWhitespace_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() =>
            Guard.Against.RelativeOrBarePath(" ", "path"));
    }

    [Fact]
    public void RelativeOrBarePath_WithCustomMessage_ExceptionContainsMessage()
    {
        const string custom = "Custom path error message.";

        var ex = Assert.Throws<ArgumentException>(() =>
            Guard.Against.RelativeOrBarePath("cert.pfx", "path", custom));

        Assert.Contains(custom, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void RelativeOrBarePath_ParamNameIsPreservedOnTraversalViolation()
    {
        var ex = Assert.Throws<ArgumentException>(() =>
            Guard.Against.RelativeOrBarePath(@"C:\a\..\b\cert.pfx", "mySpecialParam"));

        Assert.Equal("mySpecialParam", ex.ParamName);
    }
}
