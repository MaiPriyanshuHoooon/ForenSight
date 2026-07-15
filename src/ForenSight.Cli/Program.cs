using System.CommandLine;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;

// ForenSight CLI — headless entry point. Every module is invocable here before any GUI
// wiring; the GUI is a thin shell over this same registry (Planning.md §19 CLI-first).

var registry = ModuleRegistry.CreateDefault();
// Real collector modules live in ForenSight.Modules, which references ForenSight.Core for
// the contract types (ICollectorModule, Fact, ...). Core.ModuleRegistry.CreateDefault()
// cannot register them directly without a circular project reference (Core -> Modules ->
// Core), so the CLI — the actual composition root, per Planning.md §19 "CLI-first" — wires
// the default module set here. The GUI will do the same against this identical registry.
registry.Register(new OsMetricsModule());

var root = new RootCommand("ForenSight — on-scene DFIR triage (read-only, offline-first).");

// ---- triage list-modules --------------------------------------------------------------
var listCommand = new Command("list-modules", "List modules applicable to this host OS.");
listCommand.SetAction(_ =>
{
    var host = HostOsDetector.Current;
    Console.WriteLine($"Host OS: {host}");
    var modules = registry.ForHost(host);
    if (modules.Count == 0)
    {
        Console.WriteLine("(no modules apply to this host)");
        return 0;
    }

    Console.WriteLine($"{modules.Count} module(s):");
    foreach (var m in modules)
        Console.WriteLine($"  {m.Id,-28} {m.DisplayName}  [{string.Join(",", m.SupportedOs)}]");
    return 0;
});
root.Subcommands.Add(listCommand);

// ---- triage scan ----------------------------------------------------------------------
var moduleOption = new Option<string>("--module", "-m") { Description = "Module id to run.", Required = true };
var targetOption = new Option<string>("--target", "-t") { Description = "Target path/volume to read (read-only).", Required = true };
var outputOption = new Option<string>("--output", "-o") { Description = "Report output directory (the only path written to).", Required = true };
var labOption = new Option<bool>("--lab", "-l") { Description = "Lab Mode: unlock heavy analysis (default is fast Live Triage)." };

var scanCommand = new Command("scan", "Run a module against a target and write collected facts.");
scanCommand.Options.Add(moduleOption);
scanCommand.Options.Add(targetOption);
scanCommand.Options.Add(outputOption);
scanCommand.Options.Add(labOption);

scanCommand.SetAction(async (parseResult, cancellationToken) =>
{
    try
    {
        var moduleId = parseResult.GetValue(moduleOption)!;
        var target = parseResult.GetValue(targetOption)!;
        var output = parseResult.GetValue(outputOption)!;
        var lab = parseResult.GetValue(labOption);

        var module = registry.Find(moduleId);
        if (module is null)
        {
            Console.Error.WriteLine($"Unknown module '{moduleId}'. Run 'list-modules' to see available ids.");
            return 1;
        }

        // Output dir is the ONLY location we may write to.
        Directory.CreateDirectory(output);

        var progress = new ProgressBroadcaster();
        progress.Updated += p =>
            Console.Error.WriteLine($"[{p.Phase}] items={p.ItemsProcessed} hits={p.Hits}");

        var footprint = new FootprintLog();
        using var store = new EphemeralFactStore();

        var context = new CollectionContext
        {
            TargetPath = target,
            OutputDirectory = output,
            LabMode = lab,
            Progress = progress,
            Footprint = footprint,
        };

        progress.SetPhase("Initialization");
        if (!module.SupportedOs.Contains(HostOsDetector.Current))
            Console.Error.WriteLine($"Note: '{module.Id}' does not apply to {HostOsDetector.Current}; it will return no facts.");

        var scanStart = DateTimeOffset.UtcNow;
        var facts = await module.CollectAsync(context, cancellationToken);
        var scanEnd = DateTimeOffset.UtcNow;
        foreach (var fact in facts)
            store.Add(fact);

        progress.SetPhase("Report Generation");
        var factsPath = Path.Combine(output, "facts.json");
        var footprintPath = Path.Combine(output, "footprint.json");
        var reportPath = Path.Combine(output, "report.html");
        await File.WriteAllTextAsync(
            factsPath,
            JsonSerializer.Serialize(store.All().ToList(), ForenSightJsonContext.Default.ListFact),
            cancellationToken);
        await File.WriteAllTextAsync(
            footprintPath,
            JsonSerializer.Serialize(footprint.Snapshot().ToList(), ForenSightJsonContext.Default.ListFootprintEntry),
            cancellationToken);

        var metadata = new ScanMetadata(
            ToolVersion: "1.0.0",
            ScanStartUtc: scanStart,
            ScanEndUtc: scanEnd,
            HostOs: HostOsDetector.Current,
            // Real privilege state, phrased to match the elevation wording in FootprintEntry.Detail.
            PrivilegeLevel: Environment.IsPrivilegedProcess ? "Elevated (root)" : "Standard (unprivileged)",
            ModulesRun: new List<ModuleRun> { new(module.Id, module.DisplayName) });
        var payload = new ReportPayload(metadata, store.All().ToList(), footprint.Snapshot().ToList());
        await ReportGenerator.WriteAsync(output, payload, cancellationToken);

        var snapshot = progress.Snapshot;
        Console.WriteLine($"Done: {facts.Count} fact(s), {snapshot.Hits} hit(s).");
        Console.WriteLine($"  {factsPath}");
        Console.WriteLine($"  {footprintPath}");
        Console.WriteLine($"  {reportPath}");
        return 0;
    }
    catch (Exception ex)
    {
        // Contain any failure to stderr + non-zero exit. An unhandled exception would abort
        // the process and let the OS crash reporter (e.g. macOS CrashReporter) write an .ips
        // file onto the target machine — a forbidden write. Write NOTHING but stderr here.
        Console.Error.WriteLine($"scan failed: {ex.GetType().Name}: {ex.Message}");
        return 1;
    }
});
root.Subcommands.Add(scanCommand);

return await root.Parse(args).InvokeAsync();
