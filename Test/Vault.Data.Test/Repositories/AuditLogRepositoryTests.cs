// <copyright file="AuditLogRepositoryTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Data.Repositories;
using Xunit;

namespace Vault.Data.Test.Repositories;

/// <summary>
/// Contains unit tests for the <see cref="AuditLogRepository"/> class.
/// </summary>
public class AuditLogRepositoryTests
{
    /// <summary>
    /// Tests that the AuditLogRepository constructor allows a null logger factory.
    /// </summary>
    [Fact]
    public void Constructor_Allows_Null_LoggerFactory()
    {
        var cf = new FakeConnectionFactory();

        var repo = new AuditLogRepository(cf, null);

        Assert.NotNull(repo);
    }
}
