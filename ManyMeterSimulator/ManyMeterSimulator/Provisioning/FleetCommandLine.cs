using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using ManyMeterSimulator.Networking.Registry;

namespace ManyMeterSimulator.Provisioning;

/// <summary>
/// <c>ManyMeterSimulator fleet …</c>: builds and runs a balanced fleet from the shell, against the
/// same data folder the service uses. Run it only while the service is stopped, as the service
/// user, from the app folder; the service picks the result up when it starts.
///
/// <list type="bullet">
/// <item><c>fleet plan &lt;spec.json&gt;</c> prints the wave × cell table and changes nothing.</item>
/// <item><c>fleet create &lt;spec.json&gt; [--reset]</c> creates the batches, all stopped.
/// Existing batches are refused unless <c>--reset</c> clears them first.</item>
/// <item><c>fleet run-waves &lt;n&gt; [--skip &lt;label prefix&gt;]…</c> marks waves 1..n running and
/// every later wave stopped. Cells whose label starts with a skipped prefix stay stopped.</item>
/// <item><c>fleet export-registration &lt;dir&gt;</c> writes the HES registration files for every
/// fleet batch.</item>
/// </list>
/// </summary>
public static class FleetCommandLine
{
    public const string Verb = "fleet";

    public static readonly JsonSerializerOptions SpecJson = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        Converters = { new JsonStringEnumConverter() },
    };

    public static bool IsFleetCommand(string[] args) =>
        args.Length > 0 && string.Equals(args[0], Verb, StringComparison.OrdinalIgnoreCase);

    public static int Run(IServiceProvider services, string[] args, TextWriter output)
    {
        try
        {
            string command = args.Length > 1 ? args[1].ToLowerInvariant() : "";
            string argument = args.Length > 2 ? args[2] : "";

            switch (command)
            {
                case "plan":
                    Print(BalancedFleetPlanner.Plan(ReadSpec(argument)), output);
                    return 0;

                case "create":
                    return Create(services, ReadSpec(argument), args.Contains("--reset", StringComparer.OrdinalIgnoreCase), output);

                case "run-waves":
                    return RunWaves(services.GetRequiredService<MeterRegistry>(), ParseWave(argument), output, OptionValues(args, "--skip"));

                case "export-registration":
                    return ExportRegistration(services, argument, output);

                default:
                    output.WriteLine("Usage: fleet plan|create <spec.json> [--reset] | run-waves <n> [--skip <label prefix>]... | export-registration <dir>");
                    return 2;
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or JsonException or FormatException or ArgumentException)
        {
            output.WriteLine("fleet: " + ex.Message);
            return 1;
        }
    }

    public static FleetSpec ReadSpec(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("Give the fleet spec file.");
        }

        return JsonSerializer.Deserialize<FleetSpec>(File.ReadAllText(path), SpecJson)
            ?? throw new InvalidOperationException("The fleet spec file is empty.");
    }

    public static int Create(IServiceProvider services, FleetSpec spec, bool reset, TextWriter output)
    {
        var registry = services.GetRequiredService<MeterRegistry>();
        var templates = services.GetRequiredService<TemplateRegistry>();
        var bindings = services.GetRequiredService<NetworkBindingValidator>();
        IReadOnlyList<PlannedBatch> plan = BalancedFleetPlanner.Plan(spec);

        foreach (FleetCell cell in spec.Cells)
        {
            if (!templates.Exists(cell.TemplateName))
            {
                throw new InvalidOperationException($"Cell '{cell.Label}': DLMS template '{cell.TemplateName}' is not in {templates.Folder}.");
            }

            if (!bindings.Validate(cell.NicType, spec.EnvironmentKey, out string error))
            {
                throw new InvalidOperationException($"Cell '{cell.Label}': {error}");
            }
        }

        if (registry.Batches.Count > 0)
        {
            if (!reset)
            {
                throw new InvalidOperationException($"{registry.Batches.Count} batch(es) already exist. Use --reset to clear them first.");
            }

            registry.Reset();
            output.WriteLine("Cleared existing batches; allocation restarts at index 1.");
        }

        foreach (PlannedBatch planned in plan)
        {
            MeterBatch batch = registry.AddBatch(
                planned.Name,
                planned.Cell.TemplateName,
                planned.Count,
                planned.Cell.NicType,
                planned.Cell.HesTemplateId,
                environmentKey: spec.EnvironmentKey,
                customPushHeaderKind: planned.Cell.CustomPushHeaderKind);

            foreach (BatchTrafficKind kind in Enum.GetValues<BatchTrafficKind>())
            {
                registry.SetTraffic(batch.Id, kind, spec.Traffic.Contains(kind));
            }

            registry.TryStop(batch.Id);
        }

        Print(plan, output);
        output.WriteLine($"Created {plan.Count} batches, {plan.Sum(b => b.Count)} meters, all stopped.");
        return 0;
    }

    public static int RunWaves(MeterRegistry registry, int lastWave, TextWriter output, IReadOnlyList<string>? skipLabels = null)
    {
        skipLabels ??= [];
        long running = 0;
        int batches = 0;
        int skipped = 0;

        foreach (MeterBatch batch in registry.Batches)
        {
            if (!BalancedFleetPlanner.TryGetWave(batch.Name, out int wave))
            {
                continue;
            }

            string label = batch.Name[4..];
            bool skip = skipLabels.Any(prefix => label.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
            bool run = wave <= lastWave && !skip;

            if (wave <= lastWave && skip)
            {
                skipped++;
            }

            bool changed = run ? registry.TryStart(batch.Id) : registry.TryStop(batch.Id);

            if (!changed)
            {
                throw new InvalidOperationException($"Could not change batch {batch.Id} ({batch.Name}).");
            }

            if (run)
            {
                running += batch.Count;
                batches++;
            }
        }

        output.WriteLine($"Waves 1..{lastWave}: {batches} batches, {running} meters marked running; {skipped} skipped batches and later waves stopped.");
        return 0;
    }

    private static string[] OptionValues(string[] args, string option)
    {
        var values = new List<string>();

        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], option, StringComparison.OrdinalIgnoreCase))
            {
                values.Add(args[i + 1]);
            }
        }

        return [.. values];
    }

    public static int ExportRegistration(IServiceProvider services, string directory, TextWriter output)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            throw new ArgumentException("Give the output folder.");
        }

        var registry = services.GetRequiredService<MeterRegistry>();
        var factory = services.GetRequiredService<HesRegistrationDefinitionFactory>();
        var definitions = new List<HesRegistrationDefinition>();

        foreach (MeterBatch batch in registry.Batches.OrderBy(b => b.StartIndex))
        {
            if (!BalancedFleetPlanner.TryGetWave(batch.Name, out _))
            {
                continue;
            }

            int templateId = batch.HesTemplateId
                ?? throw new InvalidOperationException($"Batch {batch.Id} ({batch.Name}) has no HES template id.");

            definitions.Add(factory.Create(batch, templateId));
        }

        RegistrationExportSummary summary = HesRegistrationExport.Write(directory, definitions, DateTime.UtcNow);
        output.WriteLine($"Wrote registration for {summary.Meters} meters in {summary.Batches} batches:");

        foreach (string file in summary.Files)
        {
            output.WriteLine("  " + file);
        }

        return 0;
    }

    public static void Print(IReadOnlyList<PlannedBatch> plan, TextWriter output)
    {
        string[] cells = plan.Select(b => b.Cell.Label).Distinct().ToArray();
        output.WriteLine("| Wave | Size | " + string.Join(" | ", cells) + " |");

        foreach (var wave in plan.GroupBy(b => b.Wave).OrderBy(g => g.Key))
        {
            var counts = cells.Select(cell => wave.Where(b => b.Cell.Label == cell).Sum(b => b.Count));
            output.WriteLine($"| W{wave.Key:D2} | {wave.Sum(b => b.Count)} | " + string.Join(" | ", counts) + " |");
        }

        var totals = cells.Select(cell => plan.Where(b => b.Cell.Label == cell).Sum(b => b.Count));
        output.WriteLine($"| Total | {plan.Sum(b => b.Count)} | " + string.Join(" | ", totals) + " |");
    }

    private static int ParseWave(string value) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int wave) && wave >= 0
            ? wave
            : throw new FormatException("Give the last wave to run as a whole number (0 stops every wave).");
}
