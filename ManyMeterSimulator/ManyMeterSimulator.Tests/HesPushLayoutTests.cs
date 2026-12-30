using MeterSimulator.DLMS;
using MeterSimulator.Models;

namespace ManyMeterSimulator.Tests;

/// <summary>
/// DLMS pushes for the 3P and CT fleet templates line up with the HES push layouts:
/// element 0 is the device id, 1 the push LN, 2 the RTC and HES serial number N sits at N + 1.
/// </summary>
public class HesPushLayoutTests
{
    // HES serial numbers whose value is a date-time octet string; every other column is a number.
    private static readonly int[] InstantDateColumns = [21, 27, 29];
    private static readonly int[] CtInstantDateColumns = [21, 27, 29, 40, 42];

    [Theory]
    [InlineData("Template-31-D2.xml", 35, 13)]
    [InlineData("MAYA_CT_D3.xml", 44, 17)]
    public void PushesCarryProfileColumnsInHesLayoutOrder(string template, int instantColumns, int blockColumns)
    {
        var session = Session(template);

        object[] instant = Decode(session, DLMSServerSession.InstantDispatchLN);
        object[] block = Decode(session, "0.5.25.9.0.255");

        Assert.Equal(instantColumns + 2, instant.Length);
        Assert.Equal(blockColumns + 2, block.Length);

        var failures = new List<string>();
        int[] dateColumns = instantColumns == 44 ? CtInstantDateColumns : InstantDateColumns;

        for (int serial = 2; serial <= instantColumns; serial++)
        {
            object value = instant[serial + 1];

            if (dateColumns.Contains(serial))
            {
                if (value is not byte[]) failures.Add($"{template} instant sn {serial} is {value?.GetType().Name ?? "null"}");
            }
            else
            {
                if (!IsNumber(value)) failures.Add($"{template} instant sn {serial} is {value?.GetType().Name ?? "null"}");
            }
        }

        for (int serial = 2; serial <= blockColumns; serial++)
        {
            if (!IsNumber(block[serial + 1])) failures.Add($"{template} block sn {serial} is {block[serial + 1]?.GetType().Name ?? "null"}");
        }

        Assert.Empty(failures);
    }

    [Fact]
    public void CtBlockCarriesKvarhQuadrantsBetweenKvahImportAndKwhExport()
    {
        var session = Session("MAYA_CT_D3.xml");

        object[] block = Decode(session, "0.5.25.9.0.255");
        double kwhImport = Convert.ToDouble(block[9]);

        // HES CT block: 8 kWh import, 9 kVAh import, 10..13 kvarh Q1..Q4, 14 kWh export, 15 kVAh export.
        Assert.Equal(Math.Round(kwhImport * 0.15, 3), Convert.ToDouble(block[11]), 1);
        Assert.Equal(0d, Convert.ToDouble(block[12]));
        Assert.Equal(0d, Convert.ToDouble(block[13]));
        Assert.Equal(Math.Round(kwhImport * 0.04, 3), Convert.ToDouble(block[14]), 1);
    }

    private static DLMSServerSession Session(string template)
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Templates", template);
        var session = new DLMSServerSession(new DLMSMeter(702, "1.0.0.0.0.255", 16, 1), path);
        session.Initialize(true);
        return session;
    }

    private static object[] Decode(DLMSServerSession session, string profile) =>
        DailyPushTests.Decode(Assert.Single(session.BuildPushPayloads(false, profile)));

    private static bool IsNumber(object? value) =>
        value is sbyte or byte or short or ushort or int or uint or long or ulong or float or double or decimal or bool;
}
