using System.Collections.Concurrent;
using System.Net;
using ManyMeterSimulator.Networking;
using ManyMeterSimulator.Networking.Nic;
using ManyMeterSimulator.ProfileSimulation;
using ManyMeterSimulator.Provisioning;
using MeterSimulator.DLMS;
using MeterSimulator.Models;
using Microsoft.Extensions.Options;

namespace ManyMeterSimulator.Brain;

/// <summary>
/// The authoritative per-meter runtime store — the single source of truth for every live
/// meter's DLMS state, keyed by the meter's stable index (see <see cref="MeterRef"/>), so the
/// same meter resolves to the same session whichever NIC its traffic arrived on.
///
/// This is NOT a cache: a session is built ONCE from the meter's batch template on first touch
/// and is then the meter's live, mutable object model. It is never rebuilt from the template on
/// reconnect (that would wipe mutations and desync what the HES pulls from what a meter would
/// push), and it is not evicted while the process runs. Both the inbound pull path
/// (<see cref="BrainMeterSimBridge"/>) and the future outbound push path resolve the same
/// instance here, which is what makes "pushed and pulled data belong to the same meter" true.
///
/// Scale note: state is in-RAM for now (test scale). Field scale (millions) will back this with
/// a persistence/paging store (SQLite) behind this same seam — nothing else holds meter state.
/// </summary>
public sealed class MeterSessionManager
{
    private readonly MeterRegistry _meterRegistry;
    private readonly TemplateRegistry _templates;
    private readonly BrainOptions _options;
    private readonly TcpOptions _tcpOptions;
    private readonly ILogger<MeterSessionManager> _logger;
    private readonly ProfileSimulationStateStore? _profileStateStore;
    private readonly Fota.FotaService? _fota;

    // Lazy so each meter's session is constructed exactly once even under concurrent first-touch.
    private ConcurrentDictionary<long, Lazy<DLMSServerSession>> _sessions = new();
    private readonly ConcurrentDictionary<int, BatchMaterializationProgress> _startingProgress = new();
    private readonly object _startLock = new();
    private readonly Dictionary<int, (MeterBatch Batch, CancellationTokenSource Cancellation)> _starts = new();

    // Keyed by batch, not meter — every meter in a batch shares the same profile-simulation
    // working model (see BatchProfileSimulationState), so there is exactly one of these per batch.
    private readonly ConcurrentDictionary<int, Lazy<BatchProfileSimulationState>> _batchProfileStates = new();

    public event Action<BatchMaterializationProgress>? OnProgressChanged;

    public MeterSessionManager(
        MeterRegistry meterRegistry,
        TemplateRegistry templates,
        IOptions<BrainOptions> options,
        IOptions<TcpOptions> tcpOptions,
        ILogger<MeterSessionManager> logger,
        ProfileSimulationStateStore? profileStateStore = null,
        Fota.FotaService? fota = null)
    {
        _meterRegistry = meterRegistry;
        _templates = templates;
        _options = options.Value;
        _tcpOptions = tcpOptions.Value;
        _logger = logger;
        _profileStateStore = profileStateStore;
        _fota = fota;
        _meterRegistry.Changed += CancelInactiveStarts;
    }

    /// <summary>Number of meters with a live session.</summary>
    public int LiveMeterCount => _sessions.Count;

    /// <summary>Gets active materialization progress for a batch being started, or null if not starting.</summary>
    public BatchMaterializationProgress? GetProgress(int batchId) =>
        _startingProgress.TryGetValue(batchId, out var p) ? p : null;

    /// <summary>
    /// Drops every live meter session. Used by the admin "reset batches" flow so a fresh batch that
    /// reuses an address (numbering restarts at 1) doesn't resolve a stale, previously-built session.
    /// In-flight connections keep the instance they already resolved; new ones rebuild from template.
    /// </summary>
    public void Clear()
    {
        lock (_startLock)
        {
            foreach (var start in _starts.Values) start.Cancellation.Cancel();
            Interlocked.Exchange(ref _sessions, new());
            _startingProgress.Clear();
        }
    }

    private void CancelInactiveStarts()
    {
        lock (_startLock)
        {
            foreach (var start in _starts.Values)
            {
                if (start.Batch.Status != BatchStatus.Starting ||
                    !ReferenceEquals(_meterRegistry.GetBatchForIndex(start.Batch.StartIndex), start.Batch))
                    start.Cancellation.Cancel();
            }
        }
    }

    /// <summary>
    /// Drops only one batch's materialized sessions. Used when a simulation working-state mode is
    /// enabled for that batch so the next access reloads its per-meter working XML rather than the
    /// immutable source template.
    /// </summary>
    public void ClearBatch(int batchId)
    {
        MeterBatch? batch = _meterRegistry.Batches.FirstOrDefault(candidate => candidate.Id == batchId);
        if (batch is null)
        {
            return;
        }

        foreach (long index in _sessions.Keys)
        {
            if (index >= batch.StartIndex && index <= batch.EndIndex)
            {
                _sessions.TryRemove(index, out _);
            }
        }
    }

    /// <summary>
    /// Returns the authoritative session for a meter, building it once on first touch.
    /// Throws if the meter belongs to no batch or its template can't be resolved — callers on
    /// the inbound path should already have rejected such connections (see the listener's
    /// no-template gate).
    /// </summary>
    public DLMSServerSession GetOrCreate(MeterRef meter)
        => GetOrCreate(meter, _sessions);

    public bool RecordResponseSent(MeterRef meter, byte[] response)
    {
        if (!_sessions.TryGetValue(meter.Index, out Lazy<DLMSServerSession>? existing)
            || !existing.IsValueCreated)
            return false;

        DLMSServerSession session = existing.Value;
        lock (session) return session.RecordResponseSent(response);
    }

    public void ResetAssociation(MeterRef meter)
    {
        if (!_sessions.TryGetValue(meter.Index, out Lazy<DLMSServerSession>? existing)
            || !existing.IsValueCreated)
        {
            return;
        }

        DLMSServerSession session = existing.Value;

        lock (session)
        {
            uint invocationCounter = session.Ciphering.InvocationCounter;
            session.ResetCommandSession();
            session.Reset();

            // A TCP reconnect must not rewind the meter's security counter.
            session.Ciphering.InvocationCounter = invocationCounter;
        }
    }

    private DLMSServerSession GetOrCreate(MeterRef meter, ConcurrentDictionary<long, Lazy<DLMSServerSession>> sessions)
    {
        Lazy<DLMSServerSession> lazy = sessions.GetOrAdd(
            meter.Index,
            _ => new Lazy<DLMSServerSession>(() => Build(meter), LazyThreadSafetyMode.ExecutionAndPublication));

        try
        {
            return lazy.Value;
        }
        catch
        {
            // Don't cache a failed build — a later attempt (e.g. after the template is fixed) should retry.
            sessions.TryRemove(meter.Index, out _);
            throw;
        }
    }

    private DLMSServerSession Build(MeterRef meterRef)
    {
        MeterBatch batch = _meterRegistry.GetBatchForIndex(meterRef.Index)
            ?? throw new InvalidOperationException($"Meter {meterRef} belongs to no batch (no template).");

        string sourceTemplatePath = _templates.ResolveOrThrow(batch.TemplateName);
        string templatePath = sourceTemplatePath;
        bool shiftProfileTimestamps = true;
        // Every meter in the batch is given the SAME working-XML path (batch-scoped, not
        // meter-scoped — see ProfileSimulationStateStore), so TemplateModelCache.Shared.Get hands
        // back the identical shared GXDLMSObjectCollection to each of them.
        if (_profileStateStore is not null
            && _profileStateStore.TryGetOrCreate(batch, sourceTemplatePath, out ProfileWorkingModel workingModel))
        {
            templatePath = workingModel.ModelPath;
            shiftProfileTimestamps = false;
        }

        var meter = new DLMSMeter(meterRef.Index, _options.LogicalName, _options.ClientAddress, _options.ServerAddress);

        // For TCP meters the source address of an outbound push MUST be the meter's own IPv6 (the
        // same address HES pulls from) so the receiver correlates the push by source IP. MQTT meters
        // reserve an IP but do not use a TCP source binding. The periodic-timer PushConfig stays null —
        // push is on-demand (the dashboard "Send Push" button drives DLMSServerSession.PushNow).
        IPAddress? sourceAddress = meterRef.Nic == NicType.Tcp4G
            ? MeterAddressing.ComputeAddress(_tcpOptions.AddressPrefix, meterRef.Index)
            : null;

        var session = new DLMSServerSession(
            meter,
            templatePath,
            pushConfig: null,
            sourceAddress: sourceAddress,
            shiftProfileTimestamps: shiftProfileTimestamps);
        session.Initialize(true);
        session.Fota = _fota?.Bind(batch, meterRef.Index);

        _logger.LogDebug(
            "Built meter session {Meter} (index {Index}, serial {Serial}, template {Template})",
            meterRef, meterRef.Index, meter.MeterNo, batch.TemplateName);

        return session;
    }

    /// <summary>
    /// Returns the batch's shared profile-simulation state, building it once on first touch. Null
    /// when profile simulation is disabled or the batch's working model can't be resolved.
    /// </summary>
    public BatchProfileSimulationState? GetOrCreateBatchProfileState(MeterBatch batch)
    {
        if (_profileStateStore is null)
        {
            return null;
        }

        string sourceTemplatePath = _templates.ResolveOrThrow(batch.TemplateName);
        if (!_profileStateStore.TryGetOrCreate(batch, sourceTemplatePath, out ProfileWorkingModel model))
        {
            return null;
        }

        Lazy<BatchProfileSimulationState> lazy = _batchProfileStates.GetOrAdd(
            batch.Id,
            _ => new Lazy<BatchProfileSimulationState>(
                () => new BatchProfileSimulationState(model.ModelPath),
                LazyThreadSafetyMode.ExecutionAndPublication));

        return lazy.Value;
    }

    /// <summary>
    /// Every currently-materialized meter in a batch's index range. Deliberately does NOT force
    /// materialization: a meter that hasn't been touched yet will seed itself with the shared
    /// working model's current values the first time it IS built (see the constructor's seeding
    /// loop in DLMSServerSession), so only already-live meters need an explicit sync here.
    /// </summary>
    public IReadOnlyList<DLMSMeter> GetMaterializedMeters(MeterBatch batch)
    {
        var meters = new List<DLMSMeter>();
        foreach (KeyValuePair<long, Lazy<DLMSServerSession>> entry in _sessions)
        {
            if (entry.Key >= batch.StartIndex && entry.Key <= batch.EndIndex && entry.Value.IsValueCreated)
            {
                meters.Add(entry.Value.Value.Meter);
            }
        }

        return meters;
    }

    /// <summary>Persists a batch's shared profile-simulation working model to disk.</summary>
    public void SaveProfileWorkingState(MeterBatch batch, BatchProfileSimulationState batchState)
    {
        if (_profileStateStore is null || !_profileStateStore.Enabled)
        {
            throw new InvalidOperationException("Profile simulation working-state persistence is disabled.");
        }

        string sourceTemplatePath = _templates.ResolveOrThrow(batch.TemplateName);
        if (!_profileStateStore.TryGetOrCreate(batch, sourceTemplatePath, out ProfileWorkingModel model))
        {
            throw new InvalidOperationException("No working XML could be resolved for the simulated batch.");
        }

        _profileStateStore.Save(model, batchState.Save);
    }

    /// <summary>
    /// Starts a batch asynchronously: marks status as Starting, materializes all meter sessions in
    /// background chunks without blocking the UI thread, and sets status to Running upon completion.
    /// </summary>
    public Task StartBatchAsync(int batchId, CancellationToken cancellationToken = default)
    {
        MeterBatch? batch = _meterRegistry.Batches.FirstOrDefault(b => b.Id == batchId);
        return batch is null ? Task.CompletedTask : StartBatchAsync(batch, cancellationToken);
    }

    public async Task StartBatchAsync(MeterBatch batch, CancellationToken cancellationToken = default)
    {
        int batchId = batch.Id;
        CancellationTokenSource startCancellation;
        lock (_startLock)
        {
            if (_starts.ContainsKey(batchId)) return;
            if (!_meterRegistry.TryMarkStarting(batch)) return;
            startCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _starts.Add(batchId, (batch, startCancellation));
            CancelInactiveStarts();
        }
        long total = batch.EndIndex - batch.StartIndex + 1;
        var initialProgress = new BatchMaterializationProgress(batch.Id, 0, total);
        _startingProgress[batch.Id] = initialProgress;
        try
        {
            OnProgressChanged?.Invoke(initialProgress);
            await MaterializeBatchAsync(batch, cancellationToken: startCancellation.Token);
            startCancellation.Token.ThrowIfCancellationRequested();
            _meterRegistry.TryCompleteStart(batch);
        }
        catch (OperationCanceledException)
        {
            // Shutdown retains start intent; operator Stop/Delete/Reset has already changed it.
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to start batch {BatchId} ({BatchName})", batchId, batch.Name);
            _meterRegistry.TryCompleteStart(batch, BatchStatus.Stopped);
            throw;
        }
        finally
        {
            _startingProgress.TryRemove(batchId, out _);
            lock (_startLock)
            {
                _starts.Remove(batchId);
                startCancellation.Dispose();
            }
            var finalProgress = new BatchMaterializationProgress(batch.Id,
                batch.Status == BatchStatus.Running ? total : 0, total);
            OnProgressChanged?.Invoke(finalProgress);
        }
    }

    /// <summary>
    /// Materializes every meter in a batch, fanned out across up to <see cref="Environment.ProcessorCount"/>
    /// worker threads.
    ///
    /// <para>
    /// This is safe to parallelize because the two things every meter touches on first build are
    /// already designed for concurrent first-touch: <see cref="GetOrCreate"/> itself
    /// (ConcurrentDictionary + Lazy&lt;T&gt; with ExecutionAndPublication) and
    /// <see cref="TemplateModelCache"/> underneath it (same pattern). Before this, materializing a
    /// batch ran the whole loop on ONE thread — for a fleet-scale batch (lakhs of meters) that pins
    /// a single core for minutes even though the work is trivially parallel and the machine has many
    /// idle cores the whole time.
    /// </para>
    /// </summary>
    public async Task<IReadOnlyList<(MeterRef Meter, DLMSServerSession Session)>> MaterializeBatchAsync(
        MeterBatch batch,
        IProgress<BatchMaterializationProgress>? progress = null,
        CancellationToken cancellationToken = default,
        int? maximumMeters = null,
        bool selectRandomly = false)
    {
        long total = Math.Min(batch.EndIndex - batch.StartIndex + 1, Math.Max(0, maximumMeters ?? int.MaxValue));
        var sessions = _sessions;

        // A partial benchmark must not repeatedly favour the first meter IDs in a batch. Generate
        // a unique random sample before materializing sessions; full-batch callers keep the cheap
        // sequential path.
        IReadOnlyList<long>? selectedIndexes = null;
        if (selectRandomly && total < batch.Count)
        {
            var picked = new HashSet<long>();
            while (picked.Count < total)
                picked.Add(Random.Shared.NextInt64(batch.StartIndex, batch.EndIndex + 1));
            selectedIndexes = picked.ToList();
        }

        await Task.Yield();

        if (total > int.MaxValue)
        {
            throw new NotSupportedException($"Batch of {total} meters exceeds what can be materialized in one call.");
        }

        var result = new (MeterRef Meter, DLMSServerSession Session)[total];
        long materialized = 0;
        const int progressStride = 500;

        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount),
            CancellationToken = cancellationToken,
        };

        await Parallel.ForEachAsync(Enumerable.Range(0, (int)total), parallelOptions, (ordinal, ct) =>
        {
            long index = selectedIndexes is null ? batch.StartIndex + ordinal : selectedIndexes[ordinal];
            var meter = new MeterRef(index, batch.NicType);
            ct.ThrowIfCancellationRequested();
            result[ordinal] = (meter, GetOrCreate(meter, sessions));

            long count = Interlocked.Increment(ref materialized);
            if (count % progressStride == 0 || count == total)
            {
                var p = new BatchMaterializationProgress(batch.Id, count, total);
                _startingProgress[batch.Id] = p;
                progress?.Report(p);
                OnProgressChanged?.Invoke(p);
            }

            return ValueTask.CompletedTask;
        });

        _logger.LogDebug("Materialized {Count} meter session(s) for batch {BatchId} ({BatchName})",
            result.Length, batch.Id, batch.Name);

        return result;
    }

    /// <summary>Synchronous wrapper for backwards compatibility.</summary>
    public IReadOnlyList<(MeterRef Meter, DLMSServerSession Session)> MaterializeBatch(MeterBatch batch)
    {
        return MaterializeBatchAsync(batch).GetAwaiter().GetResult();
    }
}

public record BatchMaterializationProgress(int BatchId, long MaterializedCount, long TotalCount)
{
    public double Percent => TotalCount > 0 ? (MaterializedCount * 100.0 / TotalCount) : 0;
    public bool IsComplete => MaterializedCount >= TotalCount;
}
