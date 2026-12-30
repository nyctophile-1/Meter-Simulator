using System.Collections.Concurrent;
using ManyMeterSimulator.Networking.Push;
using ManyMeterSimulator.Networking.Registry;

namespace ManyMeterSimulator.Networking.Mqtt;

/// <summary>
/// Keeps one connected push pool per key and lends it to every batch that publishes there, so a
/// slot boundary opens a handful of broker connections instead of one set per batch. A failed
/// connect backs off with jitter before the broker is tried again.
/// </summary>
public sealed class SharedMqttPushPools : IAsyncDisposable
{
    private static readonly TimeSpan FirstBackoff = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan MaximumBackoff = TimeSpan.FromMinutes(5);

    private readonly ConcurrentDictionary<string, Entry> _entries = new();
    private readonly TimeProvider _clock;
    private readonly Func<double> _random;
    private int _disposed;

    public SharedMqttPushPools(TimeProvider? clock = null, Func<double>? random = null)
    {
        _clock = clock ?? TimeProvider.System;
        _random = random ?? Random.Shared.NextDouble;
    }

    /// <summary>
    /// Returns a lease on the pool for <paramref name="key"/>, connecting it with
    /// <paramref name="open"/> only when no connected pool exists. Disposing the lease leaves the
    /// pool open. <paramref name="version"/> identifies the broker settings; a new version
    /// replaces the old pool.
    /// </summary>
    public async Task<IMqttPushPool> AcquireAsync(string key, string version,
        Func<CancellationToken, Task<IMqttPushPool>> open, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);

        var entry = _entries.GetOrAdd(key, _ => new Entry());

        if (entry.Pool is { IsConnected: true } ready && entry.Version == version)
        {
            return new Lease(ready);
        }

        await entry.Gate.WaitAsync(cancellationToken);

        try
        {
            if (entry.Pool is { IsConnected: true } current && entry.Version == version)
            {
                return new Lease(current);
            }

            if (entry.Version == version && _clock.GetUtcNow() < entry.RetryAt)
            {
                throw new IOException($"Could not connect an MQTT push publisher; retrying after {entry.RetryAt:HH:mm:ss}.");
            }

            if (entry.Pool is { } stale)
            {
                entry.Pool = null;
                await stale.DisposeAsync();
            }

            if (entry.Version != version)
            {
                entry.Version = version;
                entry.Failures = 0;
            }

            try
            {
                entry.Pool = await open(cancellationToken);
                entry.Failures = 0;
                return new Lease(entry.Pool);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                entry.Failures++;
                entry.RetryAt = _clock.GetUtcNow() + Backoff(entry.Failures);
                throw;
            }
        }
        finally
        {
            entry.Gate.Release();
        }
    }

    /// <summary>In-process identity of a broker's connection settings; never logged.</summary>
    public static string VersionOf(BrokerEndpoint endpoint) =>
        $"{endpoint.Host}|{endpoint.Port}|{endpoint.UseTls}|{endpoint.Username}|{endpoint.Password.GetHashCode()}";

    /// <summary>Doubles from 15 s up to 5 min, then spreads each wait over its upper half.</summary>
    internal TimeSpan Backoff(int failures)
    {
        double seconds = Math.Min(MaximumBackoff.TotalSeconds, FirstBackoff.TotalSeconds * Math.Pow(2, Math.Min(failures - 1, 10)));

        return TimeSpan.FromSeconds(seconds * (0.5 + _random() / 2));
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        foreach (var entry in _entries.Values)
        {
            if (entry.Pool is { } pool)
            {
                await pool.DisposeAsync();
            }
        }
    }

    private sealed class Entry
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);
        public IMqttPushPool? Pool { get; set; }
        public string? Version { get; set; }
        public int Failures { get; set; }
        public DateTimeOffset RetryAt { get; set; }
    }

    private sealed class Lease(IMqttPushPool pool) : IMqttPushPool
    {
        public bool IsConnected => pool.IsConnected;

        public Task<MqttPushDelivery> PublishMeterAsync(IReadOnlyList<NicPublish> messages, CancellationToken cancellationToken,
            MqttPublishRateLimiter? rateLimiter = null) => pool.PublishMeterAsync(messages, cancellationToken, rateLimiter);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
