using System.Collections.Concurrent;
using System.Text.Json;
using ManyMeterSimulator.Brain;
using ManyMeterSimulator.Provisioning;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ManyMeterSimulator.Tests;

public class BatchTrafficTests
{
    private static readonly TimeZoneInfo India = TimeZoneInfo.FindSystemTimeZoneById("Asia/Kolkata");

    [Fact]
    public void SettingsRoundTripWithoutChangingAllocationOrBatchStatus()
    {
        var store = new MemoryStore();
        var registry = new MeterRegistry(store);
        var batch = registry.AddBatch("batch", "template", 12);
        registry.TryStart(batch.Id);
        foreach (var kind in Enum.GetValues<BatchTrafficKind>()) registry.SetTraffic(batch.Id, kind, kind != BatchTrafficKind.Routing);
        var before = registry.Snapshot();
        var restored = new MeterRegistry(store).Snapshot();
        Assert.Equal(JsonSerializer.Serialize(before), JsonSerializer.Serialize(restored));
        Assert.False(restored.Batches[0].Traffic.Routing);
        Assert.True(restored.Batches[0].Traffic.Daily);
        var imported = new MeterRegistry();
        imported.ImportSnapshot(restored);
        Assert.Equal(restored.Batches[0].Traffic, imported.Batches.Single().Traffic);
        var legacy = JsonSerializer.Deserialize<PersistedBatch>("{\"Id\":1}")!;
        Assert.True(legacy.Traffic.Routing);
        Assert.False(legacy.Traffic.Instantaneous);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(100_000)]
    [InlineData(1_000_000)]
    public void RoutingDistributionCoversEveryMeterExactlyOnceWithEvenOneSecondBuckets(long count)
    {
        long total = 0, min = long.MaxValue, max = 0;
        for (int second = 0; second < 1800; second++)
        {
            long size = BatchTrafficSchedule.FirstMeter(count, second + 1) - BatchTrafficSchedule.FirstMeter(count, second);
            total += size;
            min = Math.Min(min, size);
            max = Math.Max(max, size);
        }
        Assert.Equal(count, total);
        Assert.InRange(max - min, 0, 1);
    }

    [Theory]
    [InlineData("2026-09-13T18:29:59Z", "2026-09-13T18:30:00Z")]
    [InlineData("2026-09-13T18:30:00Z", "2026-09-13T18:30:00Z")]
    [InlineData("2026-09-13T18:30:01Z", "2026-09-14T18:30:00Z")]
    [InlineData("2026-09-13T18:59:59Z", "2026-09-14T18:30:00Z")]
    [InlineData("2026-09-13T19:00:00Z", "2026-09-14T18:30:00Z")]
    public void DailyWindowUsesIndiaMidnightAndClosesAtHalfPast(string at, string expected)
    {
        var window = BatchTrafficSchedule.Window(DateTimeOffset.Parse(at), BatchTrafficKind.Daily, India);
        Assert.Equal(DateTimeOffset.Parse(expected), window.Start);
        Assert.Equal(TimeSpan.FromMinutes(30), window.End - window.Start);
    }

    [Theory]
    [InlineData("2026-08-31T18:29:59Z", "2026-08-31T18:30:00Z")]
    [InlineData("2026-08-31T18:30:01Z", "2026-09-30T18:30:00Z")]
    [InlineData("2026-09-01T18:30:00Z", "2026-09-30T18:30:00Z")]
    [InlineData("2026-09-02T00:00:00Z", "2026-09-30T18:30:00Z")]
    public void BillingWindowRunsOnlyOnTheFirstLocalDay(string at, string expected)
    {
        var window = BatchTrafficSchedule.Window(DateTimeOffset.Parse(at), BatchTrafficKind.Billing, India);
        Assert.Equal(DateTimeOffset.Parse(expected), window.Start);
        Assert.Equal(TimeSpan.FromMinutes(30), window.End - window.Start);
    }

    [Fact]
    public async Task RoutingSendsOnePassSpreadAcrossWindowAndRepeats()
    {
        const BatchTrafficKind kind = BatchTrafficKind.Routing;
        var f = new Fixture("2026-09-13T18:30:00Z", 3, kind);
        await f.Service.StartAsync(default);
        try
        {
            await Until(() => f.Sender.Sent.Count == 1 && f.Clock.ActiveTimers == 3);
            f.Clock.Advance(TimeSpan.FromMinutes(10));
            await Until(() => f.Sender.Sent.Count == 2 && f.Clock.ActiveTimers == 3);
            f.Clock.Advance(TimeSpan.FromMinutes(10));
            await Until(() => f.Sender.Sent.Count == 3 && f.Clock.ActiveTimers == 3);
            Assert.Equal(new long[] { 1, 2, 3 }, f.Sender.Sent.ToArray());
            f.Clock.Advance(TimeSpan.FromMinutes(10));
            await Until(() => f.Sender.Sent.Count == 4);
        }
        finally
        {
            await f.Service.StopAsync(default);
            f.Service.Dispose();
        }
    }

    [Theory]
    [InlineData(BatchTrafficKind.Instantaneous, "2026-09-13T18:36:00Z", "2026-09-13T19:00:00Z")]
    [InlineData(BatchTrafficKind.Events, "2026-09-13T18:36:00Z", "2026-09-13T19:00:00Z")]
    [InlineData(BatchTrafficKind.Esw, "2026-09-13T18:36:00Z", "2026-09-13T19:00:00Z")]
    [InlineData(BatchTrafficKind.Rtc, "2026-09-13T18:36:00Z", "2026-09-13T19:00:00Z")]
    [InlineData(BatchTrafficKind.Daily, "2026-09-13T18:29:59Z", "2026-09-13T18:30:00Z")]
    [InlineData(BatchTrafficKind.Billing, "2026-09-30T18:29:59Z", "2026-09-30T18:30:00Z")]
    public async Task ScheduledProfilesWaitForBoundaryThenBurst(BatchTrafficKind kind, string at, string expected)
    {
        var f = new Fixture(at, 3, kind);
        await f.Service.StartAsync(default);
        try
        {
            await Until(() => f.Service.State(f.Batch, kind).Status == "Scheduled");
            Assert.Empty(f.Sender.Sent);
            Assert.Equal(DateTimeOffset.Parse(expected), f.Service.State(f.Batch, kind).NextWindow);
            f.Clock.Advance(DateTimeOffset.Parse(expected) - f.Clock.GetUtcNow());
            await Until(() => f.Sender.Sent.Count == 3);
            Assert.Equal([f.Batch.StartIndex, f.Batch.StartIndex + 1, f.Batch.StartIndex + 2],
                f.Sender.Sent.OrderBy(index => index));
        }
        finally
        {
            await f.Service.StopAsync(default);
            f.Service.Dispose();
        }
    }

    [Theory]
    [InlineData(900, "2026-09-13T18:45:00Z")]
    [InlineData(1800, "2026-09-13T19:00:00Z")]
    public async Task BlockLoadWaitsForNextCaptureBoundaryThenSendsCycleWithThatSlot(int period, string expected)
    {
        var f = new Fixture("2026-09-13T18:36:00Z", 3, BatchTrafficKind.BlockLoad, period);
        await f.Service.StartAsync(default);
        try
        {
            await Until(() => f.Service.State(f.Batch, BatchTrafficKind.BlockLoad).Status == "Scheduled");
            Assert.Empty(f.Sender.Sent); // no 00:06 IST push from a cycle already in progress
            Assert.Equal(DateTimeOffset.Parse(expected), f.Service.State(f.Batch, BatchTrafficKind.BlockLoad).NextWindow);
            f.Clock.Advance(DateTimeOffset.Parse(expected) - f.Clock.GetUtcNow());
            await Until(() => f.Sender.Sent.Count == 3);
            Assert.All(f.Sender.Slots, slot => Assert.Equal(DateTimeOffset.Parse(expected), slot));
            f.Clock.Advance(TimeSpan.FromSeconds(period));
            await Until(() => f.Sender.Sent.Count == 6);
        }
        finally
        {
            await f.Service.StopAsync(default);
            f.Service.Dispose();
        }
    }

    [Theory]
    [InlineData(BatchTrafficKind.BlockLoad, 900)]
    [InlineData(BatchTrafficKind.Instantaneous, 1800)]
    public async Task LateWakeAtSlotBoundaryStillSendsThatSlot(BatchTrafficKind kind, int period)
    {
        var f = new Fixture("2026-09-13T18:30:00Z", 3, kind, period);
        var first = DateTimeOffset.Parse("2026-09-13T18:30:00Z");
        var second = first.AddSeconds(period);

        await f.Service.StartAsync(default);

        try
        {
            await Until(() => f.Sender.Sent.Count == 3);

            // The timer fires a moment after the boundary, as it does on a busy host.
            f.Clock.Advance(second - f.Clock.GetUtcNow() + TimeSpan.FromMilliseconds(50));
            await Until(() => f.Sender.Sent.Count == 6);

            if (kind == BatchTrafficKind.BlockLoad)
            {
                Assert.Equal(second, f.Sender.Slots.Last());
            }
        }
        finally
        {
            await f.Service.StopAsync(default);
            f.Service.Dispose();
        }
    }

    [Fact]
    public async Task BlockLoadReportsMetersNotSentWhenCaptureWindowEnds()
    {
        var f = new Fixture("2026-09-13T18:30:00Z", 3, BatchTrafficKind.BlockLoad,
            blockPeriodSeconds: 900, concurrency: 2);
        f.Sender.BlockIndex = f.Batch.StartIndex + 1;
        await f.Service.StartAsync(default);
        try
        {
            await Until(() => f.Sender.Sent.Count == 2 && f.Sender.Blocked);
            f.Clock.Advance(TimeSpan.FromMinutes(15));
            await Until(() => f.Service.State(f.Batch, BatchTrafficKind.BlockLoad).LastBlockLoadWindow is not null);
            var report = f.Service.State(f.Batch, BatchTrafficKind.BlockLoad).LastBlockLoadWindow!;
            Assert.Equal(DateTimeOffset.Parse("2026-09-13T18:30:00Z"), report.Slot);
            Assert.Equal(3, report.Expected);
            Assert.Equal(2, report.Sent);
            Assert.Equal(1, report.Unsent);
            Assert.Equal([f.Batch.StartIndex + 1], report.UnsentMeterIndexes());
            Assert.True(f.Sender.Canceled);
        }
        finally
        {
            await f.Service.StopAsync(default);
            f.Service.Dispose();
        }
    }

    [Fact]
    public async Task OneFailedScheduledMeterDoesNotAbortTheBurst()
    {
        var f = new Fixture("2026-09-13T18:30:00Z", 3, BatchTrafficKind.Instantaneous);
        f.Sender.FailIndex = f.Batch.StartIndex + 1;
        await f.Service.StartAsync(default);
        try
        {
            await Until(() => f.Sender.Sent.Count == 2);
            f.Clock.Advance(TimeSpan.FromMinutes(30));
            await Until(() => f.Service.State(f.Batch, BatchTrafficKind.Instantaneous).Status == "Waiting for next window");
            var state = f.Service.State(f.Batch, BatchTrafficKind.Instantaneous);
            Assert.Equal(2, state.Sent);
            Assert.Equal(1, state.Failed);
            Assert.Contains("meter failed", state.Error);
            Assert.Equal([f.Batch.StartIndex, f.Batch.StartIndex + 2], f.Sender.Sent.Distinct().OrderBy(index => index));
        }
        finally
        {
            await f.Service.StopAsync(default);
            f.Service.Dispose();
        }
    }

    [Theory]
    [InlineData(900, "2026-09-13T18:45:00Z")]
    [InlineData(1800, "2026-09-13T19:00:00Z")]
    public void BlockLoadWindowUsesItsProfileCapturePeriod(int period, string expected)
    {
        var window = BatchTrafficSchedule.Window(DateTimeOffset.Parse("2026-09-13T18:36:00Z"),
            BatchTrafficKind.BlockLoad, India, period);
        Assert.Equal(DateTimeOffset.Parse(expected), window.Start);
        Assert.Equal(TimeSpan.FromSeconds(period), window.End - window.Start);
    }

    [Theory]
    [InlineData(900, "2026-09-25T14:55:00+05:30", "2026-09-25T15:00:00+05:30")]
    [InlineData(1800, "2026-09-25T14:55:00+05:30", "2026-09-25T15:00:00+05:30")]
    [InlineData(1800, "2026-09-25T01:28:00+05:30", "2026-09-25T01:30:00+05:30")]
    [InlineData(900, "2026-09-25T11:31:00+05:30", "2026-09-25T11:45:00+05:30")]
    [InlineData(1800, "2026-09-25T11:31:00+05:30", "2026-09-25T12:00:00+05:30")]
    public void BlockLoadWaitsForTheNextBoundaryInIndianTime(int period, string now, string expected)
    {
        var window = BatchTrafficSchedule.Window(DateTimeOffset.Parse(now), BatchTrafficKind.BlockLoad,
            India, period);
        Assert.Equal(DateTimeOffset.Parse(expected), window.Start);
    }

    [Fact]
    public async Task DailyWaitsForMidnightAndDoesNotRepeatAtHalfPast()
    {
        var f = new Fixture("2026-09-13T18:29:00Z", 1, BatchTrafficKind.Daily);
        await f.Service.StartAsync(default);
        await Until(() => f.Service.State(f.Batch, BatchTrafficKind.Daily).Status == "Scheduled");
        Assert.Empty(f.Sender.Sent);
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        await Until(() => f.Sender.Sent.Count == 1);
        f.Clock.Advance(TimeSpan.FromMinutes(30));
        await Until(() => f.Service.State(f.Batch, BatchTrafficKind.Daily).NextWindow == DateTimeOffset.Parse("2026-09-14T18:30:00Z"));
        Assert.Single(f.Sender.Sent);
        await f.Service.StopAsync(default);
        f.Service.Dispose();
    }

    [Theory]
    [InlineData(BatchTrafficKind.Routing)]
    [InlineData(BatchTrafficKind.Instantaneous)]
    [InlineData(BatchTrafficKind.BlockLoad)]
    [InlineData(BatchTrafficKind.Daily)]
    public async Task StopCancelsInFlightTrafficWithoutStoppingMeterBatch(BatchTrafficKind kind)
    {
        var f = new Fixture("2026-09-13T18:30:00Z", 1, kind);
        f.Sender.Block = true;
        await f.Service.StartAsync(default);
        await Until(() => f.Sender.Entered);
        f.Registry.SetTraffic(f.Batch.Id, kind, false);
        await Until(() => f.Sender.Canceled);
        Assert.Equal(BatchStatus.Running, f.Batch.Status);
        Assert.Equal("Stopped", f.Service.State(f.Batch, kind).Status);
        await f.Service.StopAsync(default);
        f.Service.Dispose();
    }

    [Fact]
    public async Task DailyDeadlineCancelsInFlightSendAtHalfPast()
    {
        var f = new Fixture("2026-09-13T18:30:00Z", 1, BatchTrafficKind.Daily);
        f.Sender.Block = true;
        await f.Service.StartAsync(default);
        await Until(() => f.Sender.Entered);
        f.Clock.Advance(TimeSpan.FromMinutes(30));
        await Until(() => f.Sender.Canceled);
        Assert.Empty(f.Sender.Sent);
        await f.Service.StopAsync(default);
        f.Service.Dispose();
    }

    [Fact]
    public async Task StoppingBatchCancelsTrafficAndKeepsItsSavedSwitch()
    {
        var f = new Fixture("2026-09-13T18:30:00Z", 1, BatchTrafficKind.Routing);
        f.Sender.Block = true;
        await f.Service.StartAsync(default);
        await Until(() => f.Sender.Entered);
        f.Registry.TryStop(f.Batch.Id);
        await Until(() => f.Sender.Canceled);
        Assert.True(f.Batch.Traffic.Routing);
        Assert.Equal("Waiting for batch", f.Service.State(f.Batch, BatchTrafficKind.Routing).Status);
        await f.Service.StopAsync(default);
        f.Service.Dispose();
    }

    [Fact]
    public async Task StartingMidWindowSkipsPastSlotsInsteadOfBursting()
    {
        var f = new Fixture("2026-09-13T18:45:00Z", 1800, BatchTrafficKind.Routing);
        await f.Service.StartAsync(default);
        await Until(() => f.Sender.Sent.Count == 1);
        Assert.Equal(901, f.Sender.Sent.Single());
        await f.Service.StopAsync(default);
        f.Service.Dispose();
    }

    private static async Task Until(Func<bool> condition)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (!condition()) await Task.Delay(5, timeout.Token);
    }

    private sealed class Fixture
    {
        public MeterRegistry Registry { get; } = new();
        public MeterBatch Batch { get; }
        public Clock Clock { get; }
        public Sender Sender { get; } = new();
        public BatchTrafficService Service { get; }
        public Fixture(string at, int count, BatchTrafficKind kind, int blockPeriodSeconds = 900, int concurrency = 32)
        {
            Clock = new Clock(DateTimeOffset.Parse(at));
            Sender.BlockPeriodSeconds = blockPeriodSeconds;
            Batch = Registry.AddBatch("batch", "template", count);
            Registry.SetTraffic(Batch.Id, BatchTrafficKind.Routing, false);
            Registry.SetTraffic(Batch.Id, kind, true);
            Registry.TryStart(Batch.Id);
            Service = new(Registry, Sender, Clock, Options.Create(new BatchTrafficOptions { MaxConcurrency = concurrency }), NullLogger<BatchTrafficService>.Instance);
        }
    }

    private sealed class Sender : IBatchTrafficSender
    {
        public ConcurrentQueue<long> Sent { get; } = new();
        public ConcurrentQueue<DateTimeOffset?> Slots { get; } = new();
        public int BlockPeriodSeconds { get; set; }
        public bool Block, Entered, Blocked, Canceled;
        public long BlockIndex { get; set; } = -1;
        public long FailIndex { get; set; } = -1;
        public int BlockCapturePeriodSeconds(MeterBatch batch) => BlockPeriodSeconds;
        public Task<IBatchTrafficSession> OpenAsync(MeterBatch batch, BatchTrafficKind kind,
            DateTimeOffset? captureSlot, CancellationToken token) =>
            Task.FromResult<IBatchTrafficSession>(new BatchTrafficSession(async (index, ct) =>
            {
                Slots.Enqueue(captureSlot);
                Entered = true;
                try
                {
                    if (Block || index == BlockIndex)
                    {
                        Blocked = true;
                        await Task.Delay(Timeout.Infinite, ct);
                    }
                }
                catch (OperationCanceledException) { Canceled = true; throw; }
                if (index == FailIndex) throw new IOException("meter failed");
                Sent.Enqueue(index);
            }, () => ValueTask.CompletedTask));
    }

    private sealed class MemoryStore : IBatchStore
    {
        private string _json = "{}";
        public BatchStoreSnapshot Load() => JsonSerializer.Deserialize<BatchStoreSnapshot>(_json)!;
        public void Save(BatchStoreSnapshot snapshot) => _json = JsonSerializer.Serialize(snapshot);
    }

    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        private readonly object _gate = new();
        private readonly List<Timer> _timers = [];
        public int ActiveTimers { get { lock (_gate) return _timers.Count(t => t.At != DateTimeOffset.MaxValue); } }
        public override DateTimeOffset GetUtcNow() { lock (_gate) return now; }
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new Timer(this, callback, state);
            lock (_gate) _timers.Add(timer);
            timer.Change(dueTime, period);
            return timer;
        }
        public void Advance(TimeSpan elapsed)
        {
            List<Timer> due;
            lock (_gate)
            {
                now += elapsed;
                due = _timers.Where(t => t.At <= now).ToList();
                foreach (var timer in due) timer.At = timer.Period > TimeSpan.Zero ? now + timer.Period : DateTimeOffset.MaxValue;
            }
            foreach (var timer in due) timer.Fire();
        }
        private sealed class Timer(Clock clock, TimerCallback callback, object? state) : ITimer
        {
            public DateTimeOffset At = DateTimeOffset.MaxValue;
            public TimeSpan Period;
            public bool Change(TimeSpan dueTime, TimeSpan period)
            {
                lock (clock._gate) { At = dueTime < TimeSpan.Zero ? DateTimeOffset.MaxValue : clock.GetUtcNow() + dueTime; Period = period; }
                return true;
            }
            public void Fire() => callback(state);
            public void Dispose() { lock (clock._gate) { At = DateTimeOffset.MaxValue; clock._timers.Remove(this); } }
            public ValueTask DisposeAsync() { Dispose(); return ValueTask.CompletedTask; }
        }
    }
}
