using System.CommandLine;
using ForenSight.Core;
using ForenSight.Modules;
using ForenSight.Modules.Licensing;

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
var contentExtractionOption = new Option<bool>("--content-extraction")
{
    Description = "OPT-IN: Lab-Mode Document + OCR Content Extraction (docs/gateways/doc-ocr-content-" +
                  "extraction.md §6). Requires --lab too — Lab Mode alone does not enable it. Parses " +
                  "PDF/Office/RTF/text/EML/MSG bodies (+bounded-depth attachments) under --target and, " +
                  "for images/scanned PDFs, OCRs via a vendored sidecar tesseract/pdfium CLI. Off by " +
                  "default (no extra file-body reads without it).",
};
var licenseOption = new Option<string?>("--license")
{
    Description = "Path to the signed USB-bound licence file (docs/gateways/licensing.md §15). REQUIRED " +
                  "to run any module: the launch-time gate verifies the Ed25519 signature + device " +
                  "binding + entitlements offline against the embedded public key. Any failure ⇒ the " +
                  "scan is refused entirely (Q7 strict — no degraded free tier).",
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
scanCommand.Options.Add(contentExtractionOption);
scanCommand.Options.Add(licenseOption);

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
        var contentExtraction = parseResult.GetValue(contentExtractionOption);
        var license = parseResult.GetValue(licenseOption);

        var footprint = new FootprintLog();

        // Launch-time licence gate (docs/gateways/licensing.md §7 Q7, LOCKED strict): verify BEFORE any
        // module resolves/executes. Any failure ⇒ refuse the whole run — zero feature access, no
        // degraded free tier. The same gate is passed to ScanRunner for the Q8 per-dispatch re-check.
        var gate = await ForenSight.Modules.Licensing.LicenseService.CreateGateAsync(license, footprint, cancellationToken, scanTargetPath: target);
        var decision = gate.Decision;
        if (!decision.IsValid)
        {
            Console.Error.WriteLine($"LICENCE REFUSED [{decision.Status}]: {decision.FailureReason}");
            foreach (var d in decision.Disclosures)
                Console.Error.WriteLine($"  - {d}");
            Console.Error.WriteLine("No module may run without a valid licence (Q7). Use 'triage license status --license <file>' to inspect.");
            return 2;
        }
        Console.Error.WriteLine($"Licence OK: {decision.Licensee} / tier {decision.Tier} / LE-verified {decision.LeVerified} / expires {decision.ExpiryUtc:u}" +
            (decision.ClockRollbackSuspected ? " [CLOCK ROLLBACK SUSPECTED — see report]" : ""));

        // 'all' = every collector the registry exposes for this host AND entitled by the licence
        // (Q6 registry gate), in registry order; otherwise a single id or a comma-separated list. Any
        // unknown id fails the whole run (same error path as a single unknown id always did).
        List<ICollectorModule> modules;
        if (string.Equals(moduleSpec, "all", StringComparison.OrdinalIgnoreCase))
        {
            modules = registry.ForHost(HostOsDetector.Current, decision).ToList();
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

        foreach (var m in modules)
            if (!m.SupportedOs.Contains(HostOsDetector.Current))
                Console.Error.WriteLine($"Note: '{m.Id}' does not apply to {HostOsDetector.Current}; it will return no facts.");

        // Shared with ForenSight.Gui — the actual scan execution lives in ForenSight.Core.ScanRunner,
        // not here, so there is exactly one implementation of "collect, analyze, persist facts,
        // render report". Analyzers come from the registry OS-unfiltered (they are OS-agnostic).
        var result = await ScanRunner.RunAsync(
            modules, registry.Analyzers, target, output, lab, progress, footprint, cancellationToken, sidecar,
            encryptionFileTriage, bitlockerKey, activeNetworkSweep, screenshot, captureRam, contentExtraction, gate);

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

// ---- triage license -------------------------------------------------------------------
var licenseCommand = new Command("license", "Inspect or (dev) provision USB-bound offline licences (§15).");

// triage license status [--license <file>]
var statusLicenseOption = new Option<string?>("--license") { Description = "Licence file to inspect. Omit to show only this host's device fingerprint." };
var licenseStatusCommand = new Command("status", "Show licence validity, tier, expiry, bound fingerprint, and this host's live fingerprint.");
licenseStatusCommand.Options.Add(statusLicenseOption);
licenseStatusCommand.SetAction(async (parseResult, ct) =>
{
    var footprint = new FootprintLog();
    var licensePath = parseResult.GetValue(statusLicenseOption);

    var (fp, source, note) = await ForenSight.Modules.Licensing.LicenseService.ReadFingerprintAsync(footprint, ct);
    Console.WriteLine($"Host device fingerprint : {fp ?? "UNREADABLE"}  (via {source})");
    if (note is not null)
        Console.WriteLine($"  serial-read note      : {note}");

    if (string.IsNullOrWhiteSpace(licensePath))
    {
        Console.WriteLine("No --license supplied — showing host fingerprint only. This is what a licence must bind to.");
        return 0;
    }

    var gate = await ForenSight.Modules.Licensing.LicenseService.CreateGateAsync(licensePath, footprint, ct);
    var d = gate.Decision;
    Console.WriteLine($"Licence status          : {d.Status}  ({(d.IsValid ? "RUNNABLE" : "REFUSED — no module runs, Q7")})");
    if (!d.IsValid)
        Console.WriteLine($"  reason                : {d.FailureReason}");
    Console.WriteLine($"  licensee              : {d.Licensee ?? "—"}");
    Console.WriteLine($"  feature tier          : {d.Tier ?? "—"}");
    Console.WriteLine($"  LE-verified (CSAM)    : {d.LeVerified}");
    Console.WriteLine($"  issued / expires      : {d.IssueUtc:u}  /  {d.ExpiryUtc:u}");
    Console.WriteLine($"  bound fingerprint     : {d.BoundFingerprint ?? "—"}");
    Console.WriteLine($"  clock rollback        : {(d.ClockRollbackSuspected ? "SUSPECTED" : "no")}");
    if (d.IsValid)
        Console.WriteLine($"  entitled modules      : {string.Join(", ", d.AllowedModuleIds.OrderBy(x => x))}");
    foreach (var line in d.Disclosures)
        Console.WriteLine($"  disclosure            : {line}");
    return d.IsValid ? 0 : 2;
});
licenseCommand.Subcommands.Add(licenseStatusCommand);

// triage license keygen-dev --out-dir <dir> --acquirers-dir <dir>   (DEV/LAB provisioning only)
var keygenOutOption = new Option<string>("--out-dir") { Description = "Directory to write the dev keypair + sealed entitlements + signed acquirer manifest (KEEP the private bundle off-repo).", Required = true };
var keygenAcquirersOption = new Option<string>("--acquirers-dir") { Description = "Directory holding the acquirer binaries ('avml', 'winpmem.exe') to pin in the signed manifest.", Required = true };
var keygenCommand = new Command("keygen-dev", "DEV/LAB: generate a dev Ed25519 keypair, sealed entitlement blob, and signed acquirer manifest. NOT the §17 lab keys.");
keygenCommand.Options.Add(keygenOutOption);
keygenCommand.Options.Add(keygenAcquirersOption);
keygenCommand.SetAction(parseResult =>
{
    ForenSight.Modules.Licensing.LicenseService.KeygenDev(parseResult.GetValue(keygenOutOption)!, parseResult.GetValue(keygenAcquirersOption)!);
    Console.WriteLine($"Dev provisioning written to {parseResult.GetValue(keygenOutOption)}. Embed license-pubkey.bin + entitlements.bin + " +
                      "forensight-acquirers.manifest(.sig) in the binary; keep dev-provisioning.json OFF-REPO.");
    return 0;
});
licenseCommand.Subcommands.Add(keygenCommand);

// triage license issue-dev --provisioning <bundle> --output <lic> [--tier FULL --le-verified --licensee X --days N]  (DEV/LAB)
var issueBundleOption = new Option<string>("--provisioning") { Description = "The dev-provisioning.json bundle from keygen-dev.", Required = true };
var issueOutputOption = new Option<string>("--output") { Description = "Path to write the signed licence file.", Required = true };
var issueTierOption = new Option<string>("--tier") { Description = "Feature tier (BASIC / STANDARD / FULL). Default FULL.", DefaultValueFactory = _ => "FULL" };
var issueLeOption = new Option<bool>("--le-verified") { Description = "Set the LE-verified flag (the CSAM §7 authority)." };
var issueLicenseeOption = new Option<string>("--licensee") { Description = "Licensee id.", DefaultValueFactory = _ => "dev-operator" };
var issueDaysOption = new Option<int>("--days") { Description = "Validity in days from now. Default 365.", DefaultValueFactory = _ => 365 };
var issueCommand = new Command("issue-dev", "DEV/LAB: mint a signed licence bound to THIS host's tool-media fingerprint.");
foreach (var o in new Option[] { issueBundleOption, issueOutputOption, issueTierOption, issueLeOption, issueLicenseeOption, issueDaysOption })
    issueCommand.Options.Add(o);
issueCommand.SetAction(async (parseResult, ct) =>
{
    var footprint = new FootprintLog();
    var json = await ForenSight.Modules.Licensing.LicenseService.IssueDevAsync(
        parseResult.GetValue(issueBundleOption)!, parseResult.GetValue(issueTierOption)!, parseResult.GetValue(issueLeOption),
        parseResult.GetValue(issueLicenseeOption)!, parseResult.GetValue(issueDaysOption), footprint, ct);
    if (json is null)
    {
        Console.Error.WriteLine("Cannot issue: this host's controller serial is unreadable, so the licence cannot be bound (Q5).");
        return 1;
    }
    await File.WriteAllTextAsync(parseResult.GetValue(issueOutputOption)!, json, ct);
    Console.WriteLine($"Signed licence written to {parseResult.GetValue(issueOutputOption)} (bound to this host's live fingerprint).");
    return 0;
});
licenseCommand.Subcommands.Add(issueCommand);
root.Subcommands.Add(licenseCommand);

return await root.Parse(args).InvokeAsync();
