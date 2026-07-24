using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Per-OS RAM Acquisition / Physical Memory Capture — Gateway Review #7
/// (docs/gateways/ram-acquisition.md), USER-APPROVED 2026-07-24, Option C (vendored-acquirer
/// orchestration), Q1–Q8 LOCKED. HIGH-RISK, individually gated. COLLECTOR-type, CAPTURE-ONLY (Q7):
/// it emits a binary artifact (the memory image, on external media) plus NEUTRAL manifest facts —
/// no verdict, no scoring, no dump parsing (all deferred to Lab / a future §8-analysis gateway).
///
/// This is the ONE module that cannot be zero-footprint on the target (Windows driver load / LiME
/// module load), so §4 honest footprint disclosure is its GOVERNING pillar. The deliverable image is
/// written ONLY to the operator's --output/external destination, NEVER the target disk (LOCKED, §4).
///
/// Opt-in ONLY (Q6): runs solely when <see cref="CollectionContext.CaptureRamOptIn"/> is set
/// (CLI --capture-ram / GUI scan-config checkbox) — NEVER in the default fast pass. Per-OS (Option C):
/// Linux = vendored AVML (userspace, no module) → LiME; Windows = vendored WinPmem (its own signed
/// .sys driver) → raw; macOS = NO physical image (Apple Silicon ceiling) — the deliverable is the
/// §8.2 logical volatile-state collector, with an honest "physical unsupported" fact. We do not have
/// AVML/WinPmem checked in and cannot fetch them offline, so the physical paths land on an honest
/// "acquirer not provisioned" degraded fact (never a throw, never a faked image); macOS is fully
/// real on this Apple-Silicon host.
/// </summary>
public sealed class RamAcquisitionModule : ICollectorModule
{
    public string Id => "crossplatform.ramacquisition";
    public string DisplayName => "RAM Acquisition";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): return empty cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        // Opt-in gate (Q6, LOCKED): NEVER in the default pass. Disclose that RAM capture was
        // available but not requested, so a report reader knows it was deliberately not run.
        if (!context.CaptureRamOptIn)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "RAM: capture NOT run — --capture-ram was not set. RAM acquisition is opt-in only (Q6): it is " +
                "slow (multi-GB), loads a kernel driver/module on Windows/Linux, and needs a capacity-checked " +
                "external destination, so it never runs in the default fast pass.");
            return Array.Empty<Fact>();
        }

        context.Progress.SetPhase("RAM Acquisition");
        context.Footprint.Record(FootprintKind.Other, Id,
            $"RAM: capture attempt on {context.HostOs}, snapshot timestamp = {DateTimeOffset.UtcNow:O}. A memory " +
            "image is a POINT-IN-TIME snapshot of a live machine — not reproducible by design (§3 non-repro note).");

        return context.HostOs switch
        {
            HostOs.MacOS => await CollectMacOsAsync(context, cancellationToken),
            HostOs.Linux => new List<Fact> { ManifestFact(await AcquireLinuxAsync(context, cancellationToken)) },
            HostOs.Windows => new List<Fact> { ManifestFact(await AcquireWindowsAsync(context, cancellationToken)) },
            _ => Array.Empty<Fact>(),
        };
    }

    // ---- macOS: honest physical-unsupported fact + §8.2 logical volatile state (real) ----------

    private async Task<IReadOnlyList<Fact>> CollectMacOsAsync(CollectionContext context, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, Id,
            "RAM: macOS physical RAM image NOT supported on Apple Silicon — SIP + Secure Boot + kext deprecation " +
            "leave no user-loadable memory driver (OSXPmem is dead). This matches industry (Volexity Surge, " +
            "Cellebrite Digital Collector also fall back to logical state). Emitting an honest unsupported fact + " +
            "the §8.2 logical volatile-state collection; NO kext attempted, NO fake image (§6 Q3, LOCKED).");

        var facts = new List<Fact>
        {
            ManifestFact(new AcquireOutcome(HostOs.MacOS,
                Mechanism: "none — physical RAM image not supported on Apple Silicon (SIP/Secure Boot; OSXPmem dead)",
                Format: "n/a", DriverOrModuleLoaded: false, Degraded: true,
                DegradedReason: "physical RAM image not supported on this platform (Apple Silicon)")),
        };

        facts.AddRange(await MacOsVolatileStateCollector.CollectAsync(Id, context, ct));
        return facts;
    }

    // ---- Linux: vendored AVML (userspace, no module) → LiME; absent-skip -----------------------

    private async Task<AcquireOutcome> AcquireLinuxAsync(CollectionContext context, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, Id,
            "RAM: Linux uses AVML (userspace /proc/kcore→/dev/crash→/dev/mem, NO kernel module — the cleanest " +
            "full-memory footprint). The LiME .ko module-load path is a DISCLOSED opt-in fallback for when AVML " +
            "reports all sources restricted — it is never silently attempted, and it is not built in this round " +
            "(per-kernel-build burden, §6 Q1). No LiME module was loaded.");

        var spec = new AcquirerSpec(
            HostOs.Linux,
            Mechanism: "AVML (MIT) — userspace /proc/kcore→/dev/crash→/dev/mem, no kernel module",
            Format: "LiME",
            EmbeddedResourceName: "ForenSight.Modules.Resources.avml",
            SidecarRelativePath: Path.Combine("acquirers", "avml"),
            ImageFileName: $"memory-{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZ}.lime",
            LoadsKernelCode: false,
            BuildArgs: output => new[] { output }); // AVML output is a positional path (file-only; see runner ceiling note)
        return await MemoryAcquirerRunner.AcquireAsync(Id, spec, context, ct);
    }

    // ---- Windows: vendored WinPmem (own signed .sys driver) → raw; absent-skip -----------------

    private async Task<AcquireOutcome> AcquireWindowsAsync(CollectionContext context, CancellationToken ct)
    {
        var spec = new AcquirerSpec(
            HostOs.Windows,
            Mechanism: "WinPmem (Apache-2.0) — own signed .sys driver, SCM-loaded (kernel-mode physical read)",
            Format: "raw",
            EmbeddedResourceName: "ForenSight.Modules.Resources.winpmem.exe",
            SidecarRelativePath: Path.Combine("acquirers", "winpmem.exe"),
            ImageFileName: $"memory-{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZ}.raw",
            LoadsKernelCode: true,
            BuildArgs: output => new[] { "--format", "raw", "-o", output });
        return await MemoryAcquirerRunner.AcquireAsync(Id, spec, context, ct);
    }

    // ---- neutral manifest fact (the §0.2/§4 fact shape) ----------------------------------------

    private Fact ManifestFact(AcquireOutcome o) =>
        new(Id, "RAM Capture Manifest", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["os"] = o.Os.ToString(),
                ["mechanism"] = o.Mechanism,
                ["driver_or_module_loaded"] = o.DriverOrModuleLoaded ? "true" : "false",
                ["format"] = o.Format,
                ["destination_path"] = o.DestinationPath,
                ["byte_count"] = o.ByteCount?.ToString(),
                ["sha256"] = o.Sha256,
                ["md5"] = o.Md5,
                ["elevated"] = Environment.IsPrivilegedProcess ? "true" : "false",
                ["degraded"] = o.Degraded ? "true" : "false",
                ["degraded_reason"] = o.DegradedReason,
            });
}
