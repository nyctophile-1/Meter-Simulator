using ManyMeterSimulator.Networking.Mqtt;
using ManyMeterSimulator.Networking.Push;

namespace ManyMeterSimulator.Tests;

public class SharedMqttPushPoolsTests
{
    [Fact]
    public async Task ConcurrentBatchesShareOneConnectAndLeasesLeaveThePoolOpen()
    {
        var shared = new SharedMqttPushPools();
        int opens = 0;
        var pool = new Pool();

        async Task<IMqttPushPool> Open(CancellationToken token)
        {
            Interlocked.Increment(ref opens);
            await Task.Delay(20, token);
            return pool;
        }

        var leases = await Task.WhenAll(Enumerable.Range(0, 50)
            .Select(_ => shared.AcquireAsync("traffic|4G", "v1", Open, CancellationToken.None)));

        foreach (var lease in leases)
        {
            await lease.DisposeAsync();
        }

        Assert.Equal(1, opens);
        Assert.False(pool.Disposed);

        await shared.DisposeAsync();

        Assert.True(pool.Disposed);
    }

    [Fact]
    public async Task FailedConnectBacksOffBeforeTryingTheBrokerAgain()
    {
        var clock = new ManualClock();
        var shared = new SharedMqttPushPools(clock, () => 1);
        int opens = 0;

        Task<IMqttPushPool> Fail(CancellationToken token)
        {
            opens++;
            throw new IOException("Could not connect an MQTT push publisher.");
        }

        await Assert.ThrowsAsync<IOException>(() => shared.AcquireAsync("k", "v1", Fail, CancellationToken.None));
        await Assert.ThrowsAsync<IOException>(() => shared.AcquireAsync("k", "v1", Fail, CancellationToken.None));

        Assert.Equal(1, opens);

        clock.Advance(TimeSpan.FromSeconds(16));
        await Assert.ThrowsAsync<IOException>(() => shared.AcquireAsync("k", "v1", Fail, CancellationToken.None));

        Assert.Equal(2, opens);

        // The second failure doubles the wait to 30 s.
        clock.Advance(TimeSpan.FromSeconds(20));
        await Assert.ThrowsAsync<IOException>(() => shared.AcquireAsync("k", "v1", Fail, CancellationToken.None));

        Assert.Equal(2, opens);
    }

    [Fact]
    public async Task DisconnectedOrChangedBrokerReplacesThePool()
    {
        var shared = new SharedMqttPushPools();
        var first = new Pool();
        var second = new Pool();
        var third = new Pool();
        var next = new Queue<Pool>([first, second, third]);

        Task<IMqttPushPool> Open(CancellationToken token) => Task.FromResult<IMqttPushPool>(next.Dequeue());

        await shared.AcquireAsync("k", "v1", Open, CancellationToken.None);

        first.Connected = false;
        await shared.AcquireAsync("k", "v1", Open, CancellationToken.None);

        Assert.True(first.Disposed);

        await shared.AcquireAsync("k", "v2", Open, CancellationToken.None);

        Assert.True(second.Disposed);
        Assert.False(third.Disposed);
    }

    [Theory]
    [InlineData(1, 15)]
    [InlineData(2, 30)]
    [InlineData(5, 240)]
    [InlineData(9, 300)]
    public void BackoffDoublesUpToFiveMinutes(int failures, int seconds)
    {
        var shared = new SharedMqttPushPools(random: () => 1);

        Assert.Equal(TimeSpan.FromSeconds(seconds), shared.Backoff(failures));
    }

    private sealed class Pool : IMqttPushPool
    {
        public bool Connected { get; set; } = true;
        public bool Disposed { get; private set; }
        public bool IsConnected => Connected && !Disposed;

        public Task<MqttPushDelivery> PublishMeterAsync(IReadOnlyList<NicPublish> messages, CancellationToken cancellationToken,
            MqttPublishRateLimiter? rateLimiter = null) => Task.FromResult(new MqttPushDelivery(messages.Count, 0));

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 30, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }
}
