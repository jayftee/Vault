// <copyright file="AuditTelemetry.cs" company="Acme">
// Copyright (c) Acme. All rights reserved.
// </copyright>

namespace Vault.Common;

/// <summary>
/// Singleton that tracks runtime audit and operation counters.
/// All counters are thread-safe via <see cref="System.Threading.Interlocked"/>.
/// </summary>
public sealed class AuditTelemetry
{
    private readonly DateTime _startedAtUtc = DateTime.UtcNow;
    private long _reads;
    private long _lists;
    private long _creates;
    private long _updates;
    private long _deletes;
    private long _restores;
    private long _dropped;
    private long _flushFailures;

    /// <summary>
    /// Gets the UTC timestamp when this instance was created (i.e. service start time).
    /// </summary>
    public DateTime StartedAtUtc => _startedAtUtc;

    /// <summary>Gets the total number of GetSecret operations since start.</summary>
    public long Reads => Interlocked.Read(ref _reads);

    /// <summary>Gets the total number of ListSecrets operations since start.</summary>
    public long Lists => Interlocked.Read(ref _lists);

    /// <summary>Gets the total number of CreateSecret operations since start.</summary>
    public long Creates => Interlocked.Read(ref _creates);

    /// <summary>Gets the total number of UpdateSecret operations since start.</summary>
    public long Updates => Interlocked.Read(ref _updates);

    /// <summary>Gets the total number of SoftDeleteSecret operations since start.</summary>
    public long Deletes => Interlocked.Read(ref _deletes);

    /// <summary>Gets the total number of RestoreSecret operations since start.</summary>
    public long Restores => Interlocked.Read(ref _restores);

    /// <summary>Gets the total number of audit entries dropped because the queue was full.</summary>
    public long Dropped => Interlocked.Read(ref _dropped);

    /// <summary>Gets the total number of audit drain flush failures since start.</summary>
    public long FlushFailures => Interlocked.Read(ref _flushFailures);

    /// <summary>Increments the <see cref="Reads"/> counter.</summary>
    public void IncrementReads() => Interlocked.Increment(ref _reads);

    /// <summary>Increments the <see cref="Lists"/> counter.</summary>
    public void IncrementLists() => Interlocked.Increment(ref _lists);

    /// <summary>Increments the <see cref="Creates"/> counter.</summary>
    public void IncrementCreates() => Interlocked.Increment(ref _creates);

    /// <summary>Increments the <see cref="Updates"/> counter.</summary>
    public void IncrementUpdates() => Interlocked.Increment(ref _updates);

    /// <summary>Increments the <see cref="Deletes"/> counter.</summary>
    public void IncrementDeletes() => Interlocked.Increment(ref _deletes);

    /// <summary>Increments the <see cref="Restores"/> counter.</summary>
    public void IncrementRestores() => Interlocked.Increment(ref _restores);

    /// <summary>Increments the <see cref="Dropped"/> counter.</summary>
    public void IncrementDropped() => Interlocked.Increment(ref _dropped);

    /// <summary>Increments the <see cref="FlushFailures"/> counter.</summary>
    public void IncrementFlushFailures() => Interlocked.Increment(ref _flushFailures);
}
