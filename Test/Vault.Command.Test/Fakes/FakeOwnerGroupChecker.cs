// <copyright file="FakeOwnerGroupChecker.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Command.Services;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// Configurable test double for <see cref="IOwnerGroupChecker"/>.
/// </summary>
internal sealed class FakeOwnerGroupChecker : IOwnerGroupChecker
{
    private readonly bool _isMember;

    /// <summary>
    /// Initializes a new instance of the <see cref="FakeOwnerGroupChecker"/> class.
    /// </summary>
    /// <param name="isMember">
    /// <see langword="true"/> to simulate the current user being a group member;
    /// <see langword="false"/> to simulate access denied.
    /// </param>
    public FakeOwnerGroupChecker(bool isMember = true) => _isMember = isMember;

    public string? LastCheckedSid { get; private set; }

    public bool IsCurrentUserMember(string groupSid)
    {
        LastCheckedSid = groupSid;
        return _isMember;
    }
}
