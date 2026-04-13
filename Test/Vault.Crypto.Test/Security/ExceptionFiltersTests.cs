// <copyright file="ExceptionFiltersTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Security;

using Vault.Crypto.Security;
using Xunit;

namespace Vault.Crypto.Test.Tests;

/// <summary>
/// Tests for <see cref="ExceptionFilters"/> to ensure fatal exceptions are always
/// classified correctly. A false negative here would silently swallow a fatal
/// exception across the entire codebase.
/// </summary>
public class ExceptionFiltersTests
{
    /// <summary>
    /// Gets a representative set of non-fatal exception types that must not
    /// be classified as fatal.
    /// </summary>
    public static TheoryData<Exception> NonFatalExceptions => new()
    {
        new InvalidOperationException(),
        new ArgumentException(),
        new ArgumentNullException(),
        new FormatException(),
        new IOException(),
        new TimeoutException(),
        new OperationCanceledException(),
        new SecurityException(),
        new ObjectDisposedException("test"),
        new NotSupportedException(),
    };

    /// <summary>
    /// Verifies that <see cref="OutOfMemoryException"/> is classified as fatal.
    /// </summary>
    [Fact]
    public void IsFatal_OutOfMemoryException_ReturnsTrue()
    {
        Assert.True(ExceptionFilters.IsFatal(new OutOfMemoryException()));
    }

    /// <summary>
    /// Verifies that <see cref="AccessViolationException"/> is classified as fatal.
    /// </summary>
    [Fact]
    public void IsFatal_AccessViolationException_ReturnsTrue()
    {
        Assert.True(ExceptionFilters.IsFatal(new AccessViolationException()));
    }

    /// <summary>
    /// Verifies that <see cref="StackOverflowException"/> is classified as fatal.
    /// </summary>
    [Fact]
    public void IsFatal_StackOverflowException_ReturnsTrue()
    {
        Assert.True(ExceptionFilters.IsFatal(new StackOverflowException()));
    }

    /// <summary>
    /// Verifies that common non-fatal exceptions are not classified as fatal.
    /// </summary>
    /// <param name="exception">A non-fatal exception instance.</param>
    [Theory]
    [MemberData(nameof(NonFatalExceptions))]
    public void IsFatal_NonFatalException_ReturnsFalse(Exception exception)
    {
        Assert.False(ExceptionFilters.IsFatal(exception));
    }
}
