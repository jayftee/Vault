// <copyright file="IOwnerGroupChecker.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Command.Services;

/// <summary>
/// Checks whether the currently logged-in Windows user is a member of a group identified by SID.
/// </summary>
public interface IOwnerGroupChecker
{
    /// <summary>
    /// Returns <see langword="true"/> when the current Windows user is a member of the group
    /// whose SID is <paramref name="groupSid"/>.
    /// </summary>
    /// <param name="groupSid">The group SID in canonical uppercase form (e.g. <c>S-1-5-32-544</c>).</param>
    /// <returns><see langword="true"/> if the user is a member; otherwise <see langword="false"/>.</returns>
    bool IsCurrentUserMember(string groupSid);
}
