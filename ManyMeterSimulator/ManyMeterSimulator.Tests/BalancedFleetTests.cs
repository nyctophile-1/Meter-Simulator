using ManyMeterSimulator.Brain;
using ManyMeterSimulator.Networking;
using ManyMeterSimulator.Networking.Nic;
using ManyMeterSimulator.Networking.Registry;
using ManyMeterSimulator.Provisioning;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace ManyMeterSimulator.Tests;

public sealed class BalancedFleetTests
{
    private static readonly long[] StagingWaves = [150, 850, 1000, 3000, 5000, 10000, 10000, 10000, 10000, 10000, 10000, 10000, 10000, 10000];

    private static IReadOnlyList<FleetCell> Cells()
    {
        var cells = new List<FleetCell>();
        var nics = new[] { ("TCP", NicType.Tcp4G), ("RF", NicType.MqttWirepas), ("4G", NicType.Mqtt4G), ("IMG", NicType.Mqtt4GImg), ("KMesh", NicType.MqttKmesh) };
        var categories = new[] { ("D1", "D1_Master.xml"), ("D2", "Template-31-D2.xml"), ("D3", "MAYA_CT_D3.xml") };

        foreach (var (nicLabel, nic) in nics)
        {
            foreach (var (category, template) in categories)
            {
                cells.Add(new FleetCell { Label = $"{nicLabel} {category}", NicType = nic, TemplateName = template, HesTemplateId = 7 });
            }
        }

        return cells;
    }

    private static FleetSpec StagingSpec(string? environment = null) => new()
    {
        Total = 100_000,
        WaveSizes = StagingWaves,
        Cells = Cells(),
        EnvironmentKey = environment,
        Traffic = [BatchTrafficKind.Routing, BatchTrafficKind.BlockLoad],
    };

    [Fact]
    public void StagingPlanIsExactAndEvenPerCell()
    {
        IReadOnlyList<PlannedBatch> plan = BalancedFleetPlanner.Plan(StagingSpec());

        Assert.Equal(210, plan.Count);
        Assert.Equal(100_000, plan.Sum(b => b.Count));

        var perCell = plan.GroupBy(b => b.Cell.Label).ToDictionary(g => g.Key, g => g.Sum(b => b.Count));
        Assert.Equal(15, perCell.Count);
        Assert.Equal(10, perCell.Values.Count(count => count == 6667));
        Assert.Equal(5, perCell.Values.Count(count => count == 6666));
    }

    [Fact]
    public void EveryWaveHoldsEveryCellWithinOneMeter()
    {
        IReadOnlyList<PlannedBatch> plan = BalancedFleetPlanner.Plan(StagingSpec());

        foreach (var wave in plan.GroupBy(b => b.Wave))
        {
            Assert.Equal(StagingWaves[wave.Key - 1], wave.Sum(b => b.Count));
            Assert.Equal(15, wave.Count());
            Assert.True(wave.Max(b => b.Count) - wave.Min(b => b.Count) <= 1);
        }

        Assert.Equal("W01 TCP D1", plan[0].Name);
        Assert.Equal("W14 KMesh D3", plan[^1].Name);
    }

    [Fact]
    public void SmallWaveSkipsCellsInsteadOfMakingEmptyBatches()
    {
        var spec = StagingSpec() with { Total = 20, WaveSizes = [5, 15] };
        IReadOnlyList<PlannedBatch> plan = BalancedFleetPlanner.Plan(spec);

        Assert.Equal(5, plan.Count(b => b.Wave == 1));
        Assert.All(plan, b => Assert.True(b.Count > 0));
        Assert.Equal(20, plan.Sum(b => b.Count));
    }

    [Fact]
    public void InvalidSpecsAreRejected()
    {
        Assert.Throws<InvalidOperationException>(() => BalancedFleetPlanner.Plan(StagingSpec() with { Total = 99_999 }));
        Assert.Throws<InvalidOperationException>(() => BalancedFleetPlanner.Plan(StagingSpec() with { WaveSizes = [100_000, 0] }));
        Assert.Throws<InvalidOperationException>(() => BalancedFleetPlanner.Plan(StagingSpec() with { Cells = [] }));

        var duplicate = Cells().Take(2).Select(c => c with { Label = "Same" }).ToArray();
        Assert.Throws<InvalidOperationException>(() => BalancedFleetPlanner.Plan(StagingSpec() with { Cells = duplicate }));
    }

    [Theory]
    [InlineData("W01 TCP D1", true, 1)]
    [InlineData("W14 KMesh D3", true, 14)]
    [InlineData("TCP 1 Lakh", false, 0)]
    [InlineData("W00 TCP D1", false, 0)]
    [InlineData("Wx1 TCP", false, 0)]
    public void WaveIsReadBackFromTheBatchName(string name, bool ok, int wave)
    {
        Assert.Equal(ok, BalancedFleetPlanner.TryGetWave(name, out int parsed));
        Assert.Equal(wave, parsed);
    }

    [Fact]
    public void CreateRefusesExistingBatchesUnlessReset()
    {
        using var provider = Services();
        var registry = provider.GetRequiredService<MeterRegistry>();
        registry.AddBatch("old", "D1_Master.xml", 5);

        Assert.Equal(1, FleetCommandLine.Run(provider, ["fleet", "create", WriteSpec(StagingSpec())], TextWriter.Null));
        Assert.Single(registry.Batches);

        Assert.Equal(0, FleetCommandLine.Create(provider, StagingSpec(), reset: true, TextWriter.Null));
        Assert.Equal(210, registry.Batches.Count);
        Assert.Equal(1, registry.Batches[0].StartIndex);
        Assert.Equal(100_000, registry.Batches[^1].EndIndex);
        Assert.All(registry.Batches, b => Assert.Equal(BatchStatus.Stopped, b.Status));
        Assert.All(registry.Batches, b => Assert.True(b.Traffic.Routing && b.Traffic.BlockLoad && !b.Traffic.Daily));
    }

    [Fact]
    public void CreateRejectsAMissingTemplateOrEnvironment()
    {
        using var provider = Services();
        var missing = StagingSpec() with { Cells = [Cells()[0] with { TemplateName = "nope.xml" }], Total = 10, WaveSizes = [10] };

        Assert.Throws<InvalidOperationException>(() => FleetCommandLine.Create(provider, missing, reset: false, TextWriter.Null));
        Assert.Throws<InvalidOperationException>(() => FleetCommandLine.Create(provider, StagingSpec("no-such-env"), reset: false, TextWriter.Null));
        Assert.Empty(provider.GetRequiredService<MeterRegistry>().Batches);
    }

    [Fact]
    public void RunWavesStartsTheFirstWavesAndStopsTheRest()
    {
        using var provider = Services();
        var registry = provider.GetRequiredService<MeterRegistry>();
        registry.AddBatch("not a fleet batch", "D1_Master.xml", 5);
        FleetCommandLine.Create(provider, StagingSpec(), reset: true, TextWriter.Null);
        registry.AddBatch("manual", "D1_Master.xml", 5);

        Assert.Equal(0, FleetCommandLine.Run(provider, ["fleet", "run-waves", "2"], TextWriter.Null));

        var running = registry.Batches.Where(b => b.Status == BatchStatus.Running).ToArray();
        Assert.Equal(30, running.Length);
        Assert.Equal(1000, running.Sum(b => b.Count));
        Assert.Equal(BatchStatus.NotStarted, registry.Batches.Single(b => b.Name == "manual").Status);

        FleetCommandLine.RunWaves(registry, 0, TextWriter.Null);
        Assert.DoesNotContain(registry.Batches, b => b.Status == BatchStatus.Running);
    }

    [Fact]
    public void RunWavesLeavesSkippedCellsStopped()
    {
        using var provider = Services();
        var registry = provider.GetRequiredService<MeterRegistry>();
        FleetCommandLine.Create(provider, StagingSpec(), reset: true, TextWriter.Null);

        Assert.Equal(0, FleetCommandLine.Run(provider, ["fleet", "run-waves", "2", "--skip", "tcp", "--skip", "RF D3"], TextWriter.Null));

        var running = registry.Batches.Where(b => b.Status == BatchStatus.Running).ToArray();
        Assert.Equal(22, running.Length);
        Assert.DoesNotContain(running, b => b.Name.Contains("TCP") || b.Name.EndsWith("RF D3"));
        Assert.Contains(running, b => b.Name == "W02 RF D2");
    }

    [Fact]
    public void CtTemplateRegistersAsCategoryD3WithItsRatios()
    {
        var factory = new HesRegistrationDefinitionFactory(Templates(), Options.Create(new BrainOptions()), Options.Create(new TcpOptions()));
        var batch = new MeterRegistry().AddBatch("ct", "MAYA_CT_D3.xml", 3, NicType.Tcp4G, hesTemplateId: 111);

        HesRegistrationDefinition d = factory.Create(batch, 111);

        Assert.Equal("D3", d.Category);
        Assert.Equal("8", d.MeterType);
        Assert.Equal(100, d.CtRatio);
        Assert.Equal(1, d.PtRatio);
    }

    [Fact]
    public void ExportWritesOneRowPerMeterWithMayaOwnership()
    {
        var factory = new HesRegistrationDefinitionFactory(Templates(), Options.Create(new BrainOptions()), Options.Create(new TcpOptions()));
        var registry = new MeterRegistry();
        var tcp = registry.AddBatch("W01 TCP D1", "D1_Master.xml", 3, NicType.Tcp4G, hesTemplateId: 31);
        var rf = registry.AddBatch("W01 RF D1", "D1_Master.xml", 2, NicType.MqttWirepas, hesTemplateId: 93);
        string folder = Path.Combine(Path.GetTempPath(), "maya-export-" + Guid.NewGuid().ToString("N"));

        try
        {
            RegistrationExportSummary summary = HesRegistrationExport.Write(
                folder, [factory.Create(tcp, 31), factory.Create(rf, 93)], new DateTime(2026, 12, 30, 10, 0, 0, DateTimeKind.Utc));

            Assert.Equal(5, summary.Meters);

            string[] nameplate = File.ReadAllLines(Path.Combine(folder, HesRegistrationExport.NameplateFile));
            string[] security = File.ReadAllLines(Path.Combine(folder, HesRegistrationExport.SecurityFile));
            string[] routing = File.ReadAllLines(Path.Combine(folder, HesRegistrationExport.RoutingFile));

            Assert.Equal(HesRegistrationDatabase.NameplateColumns, nameplate[0]);
            Assert.Equal(6, nameplate.Length);
            Assert.Equal(6, security.Length);
            Assert.Equal(6, routing.Length);

            string[] first = nameplate[1].Split(',');
            Assert.Equal(HesRegistrationDatabase.NameplateColumns.Split(',').Length, first.Length);
            Assert.Equal(HesRegistrationDefinition.OwnershipId(1).ToString(), first[0]);
            Assert.Equal("\"MY00000001\"", first[1]);
            Assert.Equal("\"1000000001MAYA\"", first[2]);
            Assert.Equal("31", first[13]);
            Assert.Equal("\"TCP\"", first[16]);

            string[] rfRoute = routing[4].Split(',');
            Assert.Equal("\"1000000004\"", rfRoute[1]);
            Assert.Equal("\"gw_0004\"", rfRoute[2]);
            Assert.Equal("3", rfRoute[6]);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    private static string WriteSpec(FleetSpec spec)
    {
        string path = Path.Combine(Path.GetTempPath(), "maya-fleet-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, System.Text.Json.JsonSerializer.Serialize(spec, FleetCommandLine.SpecJson));
        return path;
    }

    private static TemplateRegistry Templates() =>
        new(Options.Create(new TemplateOptions { Folder = Path.Combine(AppContext.BaseDirectory, "Templates") }),
            new TestEnvironment(), NullLogger<TemplateRegistry>.Instance);

    private static ServiceProvider Services()
    {
        var services = new ServiceCollection();
        services.AddSingleton(_ => new MeterRegistry());
        services.AddSingleton(_ => Templates());
        services.AddSingleton(_ => new NetworkRegistry());
        services.AddSingleton<NetworkBindingValidator>();
        return services.BuildServiceProvider();
    }

    private sealed class TestEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Test";
        public string ApplicationName { get; set; } = "Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
