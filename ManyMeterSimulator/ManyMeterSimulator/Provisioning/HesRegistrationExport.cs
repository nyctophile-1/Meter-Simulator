using System.Globalization;
using System.Text;

namespace ManyMeterSimulator.Provisioning;

public sealed record RegistrationExportSummary(long Meters, int Batches, IReadOnlyList<string> Files);

/// <summary>
/// Writes a batch's HES registration as three PostgreSQL CSV files (nameplate, metersecurity,
/// latestrouting) with the same columns and values as <see cref="HesRegistrationDatabase"/>.
///
/// <para>
/// For targets MAYA cannot reach with its own database login: an operator loads the files with
/// <c>\copy … (FORMAT csv, HEADER true)</c> on the database host. The files carry the simulator's
/// demo meter keys, so they are written owner-only and should be deleted after loading.
/// </para>
/// </summary>
public static class HesRegistrationExport
{
    public const string NameplateFile = "nameplate.csv";
    public const string SecurityFile = "metersecurity.csv";
    public const string RoutingFile = "latestrouting.csv";

    public static RegistrationExportSummary Write(string directory, IReadOnlyList<HesRegistrationDefinition> definitions, DateTime nowUtc)
    {
        Directory.CreateDirectory(directory);

        string stamp = nowUtc.ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
        string[] paths =
        [
            Path.Combine(directory, NameplateFile),
            Path.Combine(directory, SecurityFile),
            Path.Combine(directory, RoutingFile),
        ];

        using var nameplate = Open(paths[0]);
        using var security = Open(paths[1]);
        using var routing = Open(paths[2]);

        nameplate.WriteLine(HesRegistrationDatabase.NameplateColumns);
        security.WriteLine(HesRegistrationDatabase.SecurityColumns);
        routing.WriteLine(HesRegistrationDatabase.RoutingColumns);

        long meters = 0;

        foreach (HesRegistrationDefinition d in definitions)
        {
            for (long index = d.StartIndex; index <= d.EndIndex; index++)
            {
                string node = MeterNodeIds.Format(index);
                string serial = MeterRegistry.FormatSerial(index);
                var route = d.RouteFor(index);

                nameplate.WriteLine(Row(
                    HesRegistrationDefinition.OwnershipId(index).ToString(),
                    Text(serial),
                    Text(HesRegistrationDefinition.DeviceId(index)),
                    Text(d.Manufacturer),
                    Text(d.Firmware),
                    Text(d.MeterType),
                    Text(d.Category),
                    Text(d.Rating),
                    Number(d.Year),
                    Number(d.CtRatio),
                    Number(d.PtRatio),
                    stamp,
                    Text(node),
                    d.TemplateId.ToString(CultureInfo.InvariantCulture),
                    Text(MeterAddressing.ComputeAddress(d.AddressPrefix, index).ToString()),
                    d.Port.ToString(CultureInfo.InvariantCulture),
                    Text(d.Module),
                    Number(d.CapturePeriod),
                    stamp,
                    stamp));

                // Same single demo key profile as the direct insert: no separate master or FW keys.
                security.WriteLine(Row(
                    Text(serial),
                    Text(d.GlobalKey),
                    Text(d.GlobalKey),
                    Text(d.HlsSecret),
                    Text(d.HlsSecret),
                    Text(d.LlsSecret),
                    stamp));

                routing.WriteLine(Row(
                    stamp,
                    Text(node),
                    Text(route.Gateway),
                    Text(route.Sink),
                    "1",
                    stamp,
                    d.Endpoint.ToString(CultureInfo.InvariantCulture),
                    "-1",
                    "false"));

                meters++;
            }
        }

        return new RegistrationExportSummary(meters, definitions.Count, paths);
    }

    private static StreamWriter Open(string path)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.Create,
            Access = FileAccess.Write,
            Share = FileShare.None,
        };

        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new StreamWriter(new FileStream(path, options), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
        {
            NewLine = "\n",
        };
    }

    private static string Row(params string[] fields) => string.Join(',', fields);

    // Quoted, so an empty string stays an empty string; an unquoted empty field is NULL.
    private static string Text(string value) => "\"" + value.Replace("\"", "\"\"") + "\"";

    private static string Number(int? value) =>
        value.HasValue ? value.Value.ToString(CultureInfo.InvariantCulture) : "";
}
