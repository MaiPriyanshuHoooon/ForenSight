using System.Buffers.Binary;
using Serilog;
using Serilog.Events;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Serilog footprint tripwire (Gateway #15 §6.3). Serilog is a LOGGING FRAMEWORK that arrives
/// TRANSITIVELY via Eric Zimmerman's MFT parser library, onto a codebase whose
/// ForenSight.Modules.csproj says "No framework logging/telemetry in release builds (Planning.md
/// §3-4)" and whose CLAUDE.md forbids app logs, crash dumps and telemetry — because a log file
/// written during a scan is a WRITE to a seized device and a direct breach of the read-only /
/// zero-footprint pillars.
///
/// It is safe BY DEFAULT: Serilog's static <c>Log.Logger</c> starts as a silent no-op sink that
/// writes nothing until a sink is explicitly configured, and ForenSight never configures one. That
/// is exactly the kind of "safe as long as nobody touches it" property that rots silently, so it is
/// enforced here rather than left to chance — a future dependency bump, a new EZ library, or a
/// careless "let's just add a log line" cannot start writing to evidence without failing the build.
///
/// Two complementary checks, mirroring the <see cref="CriticalCsamTripwireTests"/> precedent:
/// a BEHAVIOURAL one (the live logger is provably silent even after the EZ libraries have been
/// touched) and a SOURCE-LEVEL one (nothing under src/ configures a sink at all, including on code
/// paths this test never executes).
/// </summary>
public sealed class SerilogFootprintTripwireTests
{
    [Fact]
    public void Static_Serilog_logger_is_the_silent_default_and_accepts_no_events()
    {
        // Force the EZ parser assembly to load, run its type initializers, and actually parse
        // something — if merely using the library installed a sink, this is where it shows up.
        var attribute = new byte[0x50];
        BinaryPrimitives.WriteUInt32LittleEndian(attribute.AsSpan(0x00), 0x80); // $DATA
        BinaryPrimitives.WriteUInt32LittleEndian(attribute.AsSpan(0x04), 0x50); // attribute length
        attribute[0x08] = 1;                                                     // non-resident
        BinaryPrimitives.WriteUInt16LittleEndian(attribute.AsSpan(0x20), 0x40); // data-run offset
        new byte[] { 0x21, 0x04, 0x00, 0x10, 0x00 }.CopyTo(attribute, 0x40);    // 4 clusters @ +0x1000
        Assert.Single(new MFT.Attributes.NonResidentData(attribute).DataRuns);

        // The silent default answers false at EVERY level. Any configured sink (a file sink is the
        // dangerous one) makes at least one level enabled, so this single assertion is the real
        // guard — it does not depend on Serilog's internal type names staying stable.
        foreach (var level in Enum.GetValues<LogEventLevel>())
            Assert.False(Log.Logger.IsEnabled(level),
                $"Serilog's static Log.Logger is ENABLED at {level} — a sink has been configured " +
                "somewhere. ForenSight must never configure a Serilog sink: a log file written " +
                "during a scan is a write to the target and breaks the read-only pillar " +
                "(Planning.md §3-4, CLAUDE.md).");

        // Belt-and-braces: the default really is Serilog's SilentLogger, not a real pipeline that
        // merely happens to have a high minimum level today.
        Assert.Equal("Serilog.Core.Pipeline.SilentLogger", Log.Logger.GetType().FullName);
    }

    [Fact]
    public void No_source_file_under_src_configures_a_serilog_sink()
    {
        // Assigning Log.Logger, building a LoggerConfiguration, or calling any WriteTo.* sink are
        // the three ways a sink can appear. None may exist anywhere in shipped code.
        string[] forbidden = { "LoggerConfiguration", "Log.Logger", "WriteTo.", "Serilog.Sinks" };
        var srcRoot = Path.Combine(FindRepoRoot(), "src");
        var offenders = new List<string>();

        foreach (var file in Directory.EnumerateFiles(srcRoot, "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}") ||
                file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
                continue;

            var lineNum = 0;
            foreach (var line in File.ReadLines(file))
            {
                lineNum++;
                if (line.TrimStart().StartsWith("//", StringComparison.Ordinal)) // covers "///" too
                    continue;
                foreach (var token in forbidden)
                    if (line.Contains(token, StringComparison.Ordinal))
                        offenders.Add($"{Path.GetRelativePath(srcRoot, file)}:{lineNum}: {line.Trim()}");
            }
        }

        Assert.True(offenders.Count == 0,
            "A Serilog sink is being configured in shipped code. Serilog rides in transitively via " +
            "the Eric Zimmerman MFT parser and MUST stay at its silent default — a log " +
            "file written during a scan is a write to a seized device (Planning.md §3-4, CLAUDE.md " +
            "'no framework logging, telemetry, or crash dumps in release builds'):\n" +
            string.Join('\n', offenders));
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        if (dir is null)
            throw new InvalidOperationException("Could not locate repo root (ForenSight.sln) above " + AppContext.BaseDirectory);
        return dir.FullName;
    }
}
