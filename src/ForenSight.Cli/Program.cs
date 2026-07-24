using System.CommandLine;
using ForenSight.Core;
using ForenSight.Modules;

// ForenSight CLI — headless entry point. Every module is invocable here before any GUI
// wiring; the GUI is a thin shell over this same registry + ScanRunner (Planning.md §19
// CLI-first — see ForenSight.Modules.ModuleRegistration and ForenSight.Core.ScanRunner,
// both shared verbatim with ForenSight.Gui, not reimplemented there).

var registry = ModuleRegistry.CreateDefault().RegisterDefaults();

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
var moduleOption = new Option<string>("--module", "-m")
{
    Description = "Module id to run. Accepts a single id, a comma-separated list, or 'all' " +
                  "(every module the registry exposes for this host OS, in registry order). " +
                  "'all' is standalone — it cannot be combined with explicit ids.",
    Required = true,
};
var targetOption = new Option<string>("--target", "-t") { Description = "Target path/volume to read (read-only).", Required = true };
var outputOption = new Option<string>("--output", "-o") { Description = "Report output directory (the only path written to).", Required = true };
var labOption = new Option<bool>("--lab", "-l") { Description = "Lab Mode: unlock heavy analysis (default is fast Live Triage)." };
var sidecarOption = new Option<string?>("--sidecar")
{
    Description = "Base directory holding the keywords/, keywords-regex/, hashsets/, yara/, " +
                  "yara-rules/ and encryption/ sidecar folders (keyword lists, hashsets, YARA rules, " +
                  "encryptor-process dictionary + thresholds — always local tool media, never the " +
                  "target or the network). Default: the binary's own directory.",
};
var encryptionFileTriageOption = new Option<bool>("--encryption-file-triage")
{
    Description = "Enable the Encryption/FDE §9.2 file-triage stage on the File Category walk — EFS " +
                  "bit + archive encryption bit + Shannon-entropy of unclassified large residue. Off " +
                  "by default (no extra file-body reads without it).",
};
var bitlockerKeyOption = new Option<bool>("--bitlocker-recovery-key")
{
    Description = "OPT-IN: read the BitLocker recovery key/protectors the OS already holds (Windows-" +
                  "only, needs elevation, reads a real secret disclosed in the footprint log + report). " +
                  "Off by default → protector presence/type only.",
};
var activeNetworkSweepOption = new Option<bool>("--active-network-sweep")
{
    Description = "OPT-IN: active subnet device discovery for Live/IoC (docs/gateways/live-ioc.md §6 " +
                  "Q2). v1 NOTE: the flag lands INERT — accepted and footprint-logged, but the sweep " +
                  "itself is not implemented; the passive ARP-cache read still runs regardless.",
};
var screenshotOption = new Option<bool>("--screenshot")
{
    Description = "OPT-IN: capture a desktop screenshot for Live/IoC (docs/gateways/live-ioc.md §6 " +
                  "Q5), written to --output only. macOS-implemented in v1; Windows/Linux accept the " +
                  "flag but disclose it as inert.",
};
var captureRamOption = new Option<bool>("--capture-ram")
{
    Description = "OPT-IN: capture physical RAM for the §8 module (docs/gateways/ram-acquisition.md " +
                  "§6 Q6). NEVER in the default pass — it is slow (multi-GB), loads a kernel driver/" +
                  "module on Windows/Linux (fully disclosed in the footprint log), and writes the " +
                  "image ONLY to --output/external media. macOS has no physical image (Apple Silicon) " +
                  "— it collects logical volatile state instead. Off by default.",
};

var scanCommand = new Command("scan", "Run a module against a target and write collected facts.");
scanCommand.Options.Add(moduleOption);
scanCommand.Options.Add(targetOption);
scanCommand.Options.Add(outputOption);
scanCommand.Options.Add(labOption);
scanCommand.Options.Add(sidecarOption);
scanCommand.Options.Add(encryptionFileTriageOption);
scanCommand.Options.Add(bitlockerKeyOption);
scanCommand.Options.Add(activeNetworkSweepOption);
scanCommand.Options.Add(screenshotOption);
scanCommand.Options.Add(captureRamOption);

scanCommand.SetAction(async (parseResult, cancellationToken) =>
{
    try
    {
        var moduleSpec = parseResult.GetValue(moduleOption)!;
        var target = parseResult.GetValue(targetOption)!;
        var output = parseResult.GetValue(outputOption)!;
        var lab = parseResult.GetValue(labOption);
        var sidecar = parseResult.GetValue(sidecarOption);
        var encryptionFileTriage = parseResult.GetValue(encryptionFileTriageOption);
        var bitlockerKey = parseResult.GetValue(bitlockerKeyOption);
        var activeNetworkSweep = parseResult.GetValue(activeNetworkSweepOption);
        var screenshot = parseResult.GetValue(screenshotOption);
        var captureRam = parseResult.GetValue(captureRamOption);

        // 'all' = every collector the registry exposes for this host, in registry order; otherwise
        // a single id or a comma-separated list. Any unknown id fails the whole run (same error
        // path as a single unknown id always did).
        List<ICollectorModule> modules;
        if (string.Equals(moduleSpec, "all", StringComparison.OrdinalIgnoreCase))
        {
            modules = registry.ForHost(HostOsDetector.Current).ToList();
        }
        else
        {
            modules = new List<ICollectorModule>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var id in moduleSpec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var m = registry.Find(id);
                if (m is null)
                {
                    Console.Error.WriteLine($"Unknown module '{id}'. Run 'list-modules' to see available ids.");
                    return 1;
                }
                // A comma-list may name the same collector twice ('a,a' or 'A,a') — dedupe on the
                // RESOLVED id (registry.Find is case-insensitive), preserving first-seen order.
                // Running it twice would silently double its facts and its ModuleRun entry.
                if (seen.Add(m.Id))
                    modules.Add(m);
            }
        }

        // One shared empty guard for BOTH branches: 'all' on a host with no applicable modules,
        // and a separator-only spec ('-m ","' / '-m " "') that resolves to zero ids. Either way
        // there is nothing to run — fail loudly rather than emit a silent, successful 0-fact report.
        if (modules.Count == 0)
        {
            Console.Error.WriteLine("No modules to run. Run 'list-modules' to see available ids.");
            return 1;
        }

        var progress = new ProgressBroadcaster();
        progress.Updated += p =>
            Console.Error.WriteLine($"[{p.Phase}] items={p.ItemsProcessed} hits={p.Hits}");

        var footprint = new FootprintLog();

        foreach (var m in modules)
            if (!m.SupportedOs.Contains(HostOsDetector.Current))
                Console.Error.WriteLine($"Note: '{m.Id}' does not apply to {HostOsDetector.Current}; it will return no facts.");

        // Shared with ForenSight.Gui — the actual scan execution lives in ForenSight.Core.ScanRunner,
        // not here, so there is exactly one implementation of "collect, analyze, persist facts,
        // render report". Analyzers come from the registry OS-unfiltered (they are OS-agnostic).
        var result = await ScanRunner.RunAsync(
            modules, registry.Analyzers, target, output, lab, progress, footprint, cancellationToken, sidecar,
            encryptionFileTriage, bitlockerKey, activeNetworkSweep, screenshot, captureRam);

        Console.WriteLine($"Done: {result.Facts.Count} fact(s), {progress.Snapshot.Hits} hit(s).");
        Console.WriteLine($"  {result.FactsPath}");
        Console.WriteLine($"  {result.FootprintPath}");
        Console.WriteLine($"  {result.ReportPath}");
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
