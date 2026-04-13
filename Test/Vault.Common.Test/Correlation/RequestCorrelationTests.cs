// <copyright file="RequestCorrelationTests.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Common.Correlation;
using Xunit;

namespace Vault.Common.Test.Correlation;

public sealed class RequestCorrelationTests
{
    [Fact]
    public void RequestId_DefaultValue_IsNonEmptyGuid()
    {
        var sut = new RequestCorrelation();

        Assert.False(string.IsNullOrWhiteSpace(sut.RequestId));
        Assert.True(Guid.TryParse(sut.RequestId, out _));
    }

    [Fact]
    public void RequestId_TwoInstances_HaveDifferentDefaults()
    {
        var first = new RequestCorrelation();
        var second = new RequestCorrelation();

        Assert.NotEqual(first.RequestId, second.RequestId);
    }

    [Fact]
    public void RequestId_WhenSet_ReturnsAssignedValue()
    {
        var sut = new RequestCorrelation();
        var id = Guid.NewGuid().ToString();

        sut.RequestId = id;

        Assert.Equal(id, sut.RequestId);
    }

    [Fact]
    public void UserName_DefaultValue_IsNull()
    {
        var sut = new RequestCorrelation();

        Assert.Null(sut.UserName);
    }

    [Fact]
    public void UserName_WhenSet_ReturnsAssignedValue()
    {
        var sut = new RequestCorrelation();

        sut.UserName = "DOMAIN\\alice";

        Assert.Equal("DOMAIN\\alice", sut.UserName);
    }

    [Fact]
    public void RequestCorrelation_ImplementsIRequestCorrelation()
    {
        var sut = new RequestCorrelation();

        Assert.IsAssignableFrom<IRequestCorrelation>(sut);
    }

    [Fact]
    public void RequestId_ViaInterface_ReturnsAssignedValue()
    {
        var sut = new RequestCorrelation();
        var id = Guid.NewGuid().ToString();
        sut.RequestId = id;

        IRequestCorrelation iface = sut;

        Assert.Equal(id, iface.RequestId);
    }

    [Fact]
    public void UserName_ViaInterface_ReturnsAssignedValue()
    {
        var sut = new RequestCorrelation();
        sut.UserName = "DOMAIN\\bob";

        IRequestCorrelation iface = sut;

        Assert.Equal("DOMAIN\\bob", iface.UserName);
    }
}
