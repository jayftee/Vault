using Vault.Common;

namespace Vault.Core.Test;

public class AuditTelemetryTests
{
    [Fact]
    public void StartedAtUtc_IsSetNearNow()
    {
        var before = DateTime.UtcNow;
        var telemetry = new AuditTelemetry();
        var after = DateTime.UtcNow;

        Assert.InRange(telemetry.StartedAtUtc, before, after);
    }

    [Fact]
    public void AllCounters_StartAtZero()
    {
        var t = new AuditTelemetry();

        Assert.Equal(0, t.Reads);
        Assert.Equal(0, t.Lists);
        Assert.Equal(0, t.Creates);
        Assert.Equal(0, t.Updates);
        Assert.Equal(0, t.Deletes);
        Assert.Equal(0, t.Restores);
        Assert.Equal(0, t.Dropped);
        Assert.Equal(0, t.FlushFailures);
    }

    [Fact]
    public void IncrementReads_IncrementsReadsByOne()
    {
        var t = new AuditTelemetry();

        t.IncrementReads();

        Assert.Equal(1, t.Reads);
    }

    [Fact]
    public void IncrementLists_IncrementsListsByOne()
    {
        var t = new AuditTelemetry();

        t.IncrementLists();

        Assert.Equal(1, t.Lists);
    }

    [Fact]
    public void IncrementCreates_IncrementsCreatesByOne()
    {
        var t = new AuditTelemetry();

        t.IncrementCreates();

        Assert.Equal(1, t.Creates);
    }

    [Fact]
    public void IncrementUpdates_IncrementsUpdatesByOne()
    {
        var t = new AuditTelemetry();

        t.IncrementUpdates();

        Assert.Equal(1, t.Updates);
    }

    [Fact]
    public void IncrementDeletes_IncrementsDeletesByOne()
    {
        var t = new AuditTelemetry();

        t.IncrementDeletes();

        Assert.Equal(1, t.Deletes);
    }

    [Fact]
    public void IncrementRestores_IncrementsRestoresByOne()
    {
        var t = new AuditTelemetry();

        t.IncrementRestores();

        Assert.Equal(1, t.Restores);
    }

    [Fact]
    public void IncrementDropped_IncrementsDroppedByOne()
    {
        var t = new AuditTelemetry();

        t.IncrementDropped();

        Assert.Equal(1, t.Dropped);
    }

    [Fact]
    public void IncrementFlushFailures_IncrementsFlushFailuresByOne()
    {
        var t = new AuditTelemetry();

        t.IncrementFlushFailures();

        Assert.Equal(1, t.FlushFailures);
    }

    [Fact]
    public void Counters_AreIndependent()
    {
        var t = new AuditTelemetry();

        t.IncrementReads();
        t.IncrementReads();
        t.IncrementLists();

        Assert.Equal(2, t.Reads);
        Assert.Equal(1, t.Lists);
        Assert.Equal(0, t.Creates);
    }

    [Fact]
    public void MultipleIncrements_AccumulateCorrectly()
    {
        var t = new AuditTelemetry();

        for (var i = 0; i < 5; i++)
        {
            t.IncrementDropped();
        }

        Assert.Equal(5, t.Dropped);
    }
}
