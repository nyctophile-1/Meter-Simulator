using System.Text.Json.Serialization;
using ManyMeterSimulator.Networking.CustomPush;
using ManyMeterSimulator.Networking.Nic;

namespace ManyMeterSimulator.Provisioning;

/// <summary>One NIC × meter-category combination of a balanced fleet.</summary>
public sealed record FleetCell
{
    public required string Label { get; init; }

    [JsonConverter(typeof(JsonStringEnumConverter))]
    public required NicType NicType { get; init; }

    public required string TemplateName { get; init; }

    public int? HesTemplateId { get; init; }

    [JsonConverter(typeof(JsonStringEnumConverter))]
    public CustomPushHeaderKind? CustomPushHeaderKind { get; init; }
}

/// <summary>
/// A whole fleet: the cells, how many meters run in each wave, and what every batch is bound to.
/// The wave sizes must add up to <see cref="Total"/>.
/// </summary>
public sealed record FleetSpec
{
    public required long Total { get; init; }

    public required IReadOnlyList<long> WaveSizes { get; init; }

    public required IReadOnlyList<FleetCell> Cells { get; init; }

    public string? EnvironmentKey { get; init; }

    public IReadOnlyList<BatchTrafficKind> Traffic { get; init; } = [];
}

public sealed record PlannedBatch(int Wave, FleetCell Cell, long Count)
{
    public string Name => BalancedFleetPlanner.BatchName(Wave, Cell.Label);
}

/// <summary>
/// Splits a fleet into waves where every wave holds one batch per cell.
///
/// <para>
/// A MAYA batch has exactly one NIC and one DLMS template, so a single batch cannot mix them.
/// Spreading every wave across all cells gives the same effect for ramping: starting a wave
/// always adds a balanced slice of the fleet.
/// </para>
///
/// <para>
/// Meters are dealt round-robin, slot k going to cell k mod n, and each wave takes the next run
/// of slots. Every cell therefore gets floor or ceil of the wave size divided by the cell count,
/// and the fleet totals per cell differ by at most one.
/// </para>
/// </summary>
public static class BalancedFleetPlanner
{
    public const string WavePrefix = "W";

    public static IReadOnlyList<PlannedBatch> Plan(FleetSpec spec)
    {
        Validate(spec);

        var batches = new List<PlannedBatch>();
        int cells = spec.Cells.Count;
        long dealt = 0;

        for (int wave = 0; wave < spec.WaveSizes.Count; wave++)
        {
            long before = dealt;
            long after = dealt + spec.WaveSizes[wave];

            for (int cell = 0; cell < cells; cell++)
            {
                long count = SlotsFor(cell, cells, after) - SlotsFor(cell, cells, before);

                if (count > 0)
                {
                    batches.Add(new PlannedBatch(wave + 1, spec.Cells[cell], count));
                }
            }

            dealt = after;
        }

        return batches;
    }

    public static string BatchName(int wave, string cellLabel) =>
        $"{WavePrefix}{wave:D2} {cellLabel}";

    /// <summary>Reads the wave number back from a batch name made by <see cref="BatchName"/>.</summary>
    public static bool TryGetWave(string batchName, out int wave)
    {
        wave = 0;

        if (batchName.Length < 4 || !batchName.StartsWith(WavePrefix, StringComparison.Ordinal) || batchName[3] != ' ')
        {
            return false;
        }

        return int.TryParse(batchName.AsSpan(1, 2), out wave) && wave > 0;
    }

    /// <summary>How many of the first <paramref name="slots"/> round-robin slots belong to a cell.</summary>
    private static long SlotsFor(int cell, int cells, long slots) =>
        slots / cells + (cell < slots % cells ? 1 : 0);

    private static void Validate(FleetSpec spec)
    {
        if (spec.Total <= 0 || spec.Total > MeterRegistry.MaxIndex)
        {
            throw new InvalidOperationException($"Fleet total must be between 1 and {MeterRegistry.MaxIndex}.");
        }

        if (spec.Cells.Count == 0)
        {
            throw new InvalidOperationException("A fleet needs at least one cell.");
        }

        if (spec.WaveSizes.Count is 0 or > 99 || spec.WaveSizes.Any(size => size <= 0))
        {
            throw new InvalidOperationException("A fleet needs 1 to 99 waves, each with at least one meter.");
        }

        if (spec.WaveSizes.Sum() != spec.Total)
        {
            throw new InvalidOperationException($"Wave sizes add up to {spec.WaveSizes.Sum()}, not the fleet total {spec.Total}.");
        }

        var labels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (FleetCell cell in spec.Cells)
        {
            if (string.IsNullOrWhiteSpace(cell.Label) || cell.Label.Trim() != cell.Label)
            {
                throw new InvalidOperationException("Every cell needs a label without leading or trailing spaces.");
            }

            if (!labels.Add(cell.Label))
            {
                throw new InvalidOperationException($"Cell label '{cell.Label}' is used twice.");
            }

            if (string.IsNullOrWhiteSpace(cell.TemplateName))
            {
                throw new InvalidOperationException($"Cell '{cell.Label}' has no DLMS template.");
            }
        }
    }
}
