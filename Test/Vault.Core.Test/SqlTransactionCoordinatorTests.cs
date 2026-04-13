using Vault.Core.Contracts.Cqrs;
using Vault.Core.Services.Cqrs;
using Vault.Data.Interfaces;

namespace Vault.Core.Test;

public class SqlTransactionCoordinatorTests
{

    [Fact]
    public async Task BeginAsync_OpensTransactionOnSession()
    {
        var session = new TrackingDbSession();
        var coordinator = new SqlTransactionCoordinator(session);

        await using var handle = await coordinator.BeginAsync();

        Assert.Equal(1, session.BeginCalls);
    }

    [Fact]
    public async Task CommitAsync_CommitsSessionTransaction()
    {
        var session = new TrackingDbSession();
        var coordinator = new SqlTransactionCoordinator(session);

        await using var handle = await coordinator.BeginAsync();
        await handle.CommitAsync();

        Assert.Equal(1, session.CommitCalls);
        Assert.Equal(0, session.RollbackCalls);
    }

    [Fact]
    public async Task RollbackAsync_RollsBackSessionTransaction()
    {
        var session = new TrackingDbSession();
        var coordinator = new SqlTransactionCoordinator(session);

        await using var handle = await coordinator.BeginAsync();
        await handle.RollbackAsync();

        Assert.Equal(1, session.RollbackCalls);
        Assert.Equal(0, session.CommitCalls);
    }

    [Fact]
    public async Task DisposeAsync_WithoutCommitOrRollback_AutoRollsBack()
    {
        var session = new TrackingDbSession();
        var coordinator = new SqlTransactionCoordinator(session);

        // Dispose without explicit commit/rollback
        await (await coordinator.BeginAsync()).DisposeAsync();

        Assert.Equal(1, session.RollbackCalls);
        Assert.Equal(0, session.CommitCalls);
    }

    [Fact]
    public async Task DisposeAsync_AfterCommit_DoesNotRollBack()
    {
        var session = new TrackingDbSession();
        var coordinator = new SqlTransactionCoordinator(session);

        var handle = await coordinator.BeginAsync();
        await handle.CommitAsync();
        await handle.DisposeAsync();

        Assert.Equal(0, session.RollbackCalls);
    }

    [Fact]
    public async Task DisposeAsync_AfterRollback_DoesNotRollBackAgain()
    {
        var session = new TrackingDbSession();
        var coordinator = new SqlTransactionCoordinator(session);

        var handle = await coordinator.BeginAsync();
        await handle.RollbackAsync();
        await handle.DisposeAsync();

        Assert.Equal(1, session.RollbackCalls);
    }

    [Fact]
    public async Task ForwardsCancellationTokenToBeginAsync()
    {
        var session = new TrackingDbSession();
        var coordinator = new SqlTransactionCoordinator(session);
        using var cts = new CancellationTokenSource();

        await using var handle = await coordinator.BeginAsync(cts.Token);

        Assert.Equal(cts.Token, session.LastBeginToken);
    }

    [Fact]
    public async Task ForwardsCancellationTokenToCommitAsync()
    {
        var session = new TrackingDbSession();
        var coordinator = new SqlTransactionCoordinator(session);
        using var cts = new CancellationTokenSource();

        await using var handle = await coordinator.BeginAsync();
        await handle.CommitAsync(cts.Token);

        Assert.Equal(cts.Token, session.LastCommitToken);
    }

    [Fact]
    public async Task ForwardsCancellationTokenToRollbackAsync()
    {
        var session = new TrackingDbSession();
        var coordinator = new SqlTransactionCoordinator(session);
        using var cts = new CancellationTokenSource();

        await using var handle = await coordinator.BeginAsync();
        await handle.RollbackAsync(cts.Token);

        Assert.Equal(cts.Token, session.LastRollbackToken);
    }

    private sealed class TrackingDbSession : IDbSession
    {
        public int BeginCalls { get; private set; }
        public int CommitCalls { get; private set; }
        public int RollbackCalls { get; private set; }
        public CancellationToken LastBeginToken { get; private set; }
        public CancellationToken LastCommitToken { get; private set; }
        public CancellationToken LastRollbackToken { get; private set; }

        public System.Data.IDbConnection Connection => throw new NotImplementedException();
        public System.Data.IDbTransaction? Transaction => null;

        public Task BeginTransactionAsync(CancellationToken cancellationToken = default)
        {
            BeginCalls++;
            LastBeginToken = cancellationToken;
            return Task.CompletedTask;
        }

        public Task CommitAsync(CancellationToken cancellationToken = default)
        {
            CommitCalls++;
            LastCommitToken = cancellationToken;
            return Task.CompletedTask;
        }

        public Task RollbackAsync(CancellationToken cancellationToken = default)
        {
            RollbackCalls++;
            LastRollbackToken = cancellationToken;
            return Task.CompletedTask;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
