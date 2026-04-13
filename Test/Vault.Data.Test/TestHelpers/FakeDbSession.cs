// <copyright file="FakeDbSession.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using System.Data;

using Vault.Data.Interfaces;

namespace Vault.Data.Test.TestHelpers;

/// <summary>
/// A fake <see cref="IDbSession"/> that throws <see cref="NotImplementedException"/> for all members.
/// Used in guard-clause tests to verify that repositories reject null sessions.
/// </summary>
internal class FakeDbSession : IDbSession
{
    /// <inheritdoc/>
    public IDbConnection Connection => throw new NotImplementedException();

    /// <inheritdoc/>
    public IDbTransaction? Transaction => throw new NotImplementedException();

    /// <inheritdoc/>
    public Task BeginTransactionAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();

    /// <inheritdoc/>
    public Task CommitAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();

    /// <inheritdoc/>
    public Task RollbackAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => throw new NotImplementedException();
}
