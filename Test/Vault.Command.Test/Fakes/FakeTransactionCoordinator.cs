// <copyright file="FakeTransactionCoordinator.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

using Vault.Core.Contracts.Cqrs;

namespace Vault.Command.Test.Fakes;

/// <summary>
/// In-memory test double for <see cref="ITransactionCoordinator"/>.
/// </summary>
internal sealed class FakeTransactionCoordinator : ITransactionCoordinator
{
    /// <summary>Gets the number of times <see cref="BeginAsync"/> was called.</summary>
    public int Begins { get; private set; }

    /// <summary>Gets the number of times <see cref="ITransactionHandle.CommitAsync"/> was called.</summary>
    public int Commits { get; private set; }

    /// <summary>Gets the number of times <see cref="ITransactionHandle.RollbackAsync"/> was called.</summary>
    public int Rollbacks { get; private set; }

    /// <inheritdoc/>
    public Task<ITransactionHandle> BeginAsync(CancellationToken cancellationToken = default)
    {
        Begins++;
        return Task.FromResult<ITransactionHandle>(new Handle(this));
    }

    private sealed class Handle : ITransactionHandle
    {
        private readonly FakeTransactionCoordinator _owner;

        internal Handle(FakeTransactionCoordinator owner)
        {
            _owner = owner;
        }

        public Task CommitAsync(CancellationToken cancellationToken = default)
        {
            _owner.Commits++;
            return Task.CompletedTask;
        }

        public Task RollbackAsync(CancellationToken cancellationToken = default)
        {
            _owner.Rollbacks++;
            return Task.CompletedTask;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
