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
/// §8.2 logical volatile-state collector, with an honest "physical unsupported" fact. AVML/WinPmem
/// are embedded (see the .csproj); the acquirer writes its image file directly to the off-target
/// destination and we hash the persisted file (§6 Q4). Their binaries are Linux/Windows x86-64, so
/// on this macOS arm64 dev host the physical paths extract-then-fail-to-exec and degrade honestly;
/// the macOS logical path is fully real here. On Windows a blocked full capture falls back to a
/// clearly-labeled PARTIAL §8.3 process minidump.
/// </summary>
public sealed class RamAcquisitionModule : ICollectorModule
{
    public string Id => "crossplatform.ramacquisition";

    // OS-aware report label (ModuleId/class/flag stay fixed): macOS can't produce a physical RAM
    // image on Apple Silicon — its deliverable is the §8.2 logical volatile-state collection — so the
    // honest label there is "Volatile Memory"; Windows/Linux do real physical RAM capture. Reuses the
    // registry's single OS signal (HostOsDetector.Current), no new probe.
    //
    // Pulled into a pure static function (same testability move as
    // MemoryAcquirerRunner.BuildMinidumpOutcome): HostOsDetector.Current is resolved ONCE at process
    // start with no setter, so on any single dev host only one branch of the ternary is ever live —
    // this lets a test exercise every HostOs branch without needing multiple physical/CI hosts.
    public string DisplayName => ResolveDisplayName(HostOsDetector.Current);

    internal static string ResolveDisplayName(HostOs os) => os == HostOs.MacOS ? "Live Memory" : "Memory Image";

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
                "RAM: capture NOT run — --capture-ram was not set. RAM acquisition is opt-in only: it is " +
                "slow (multi-GB), loads a kernel driver/module on Windows/Linux, and needs a capacity-checked " +
                "external destination, so it never runs in the default fast pass.");
            return Array.Empty<Fact>();
        }

        context.Progress.SetPhase("RAM Acquisition");
        context.Footprint.Record(FootprintKind.Other, Id,
            $"RAM: capture attempt on {context.HostOs}, snapshot timestamp = {DateTimeOffset.UtcNow:O}. A memory " +
            "image is a POINT-IN-TIME snapshot of a live machine — not reproducible by design (non-repro note).");

        var start = DateTimeOffset.UtcNow;
        switch (context.HostOs)
        {
            case HostOs.MacOS:
                return await CollectMacOsAsync(context, start, cancellationToken);
            case HostOs.Linux:
            {
                var outcome = await AcquireLinuxAsync(context, cancellationToken);
                return new List<Fact> { ManifestFact(outcome, start, DateTimeOffset.UtcNow, context.OutputDirectory) };
            }
            case HostOs.Windows:
            {
                var outcome = await AcquireWindowsAsync(context, cancellationToken);
                return new List<Fact> { ManifestFact(outcome, start, DateTimeOffset.UtcNow, context.OutputDirectory) };
            }
            default:
                return Array.Empty<Fact>();
        }
    }

    // ---- macOS: honest physical-unsupported fact + §8.2 logical volatile state (real) ----------

    private async Task<IReadOnlyList<Fact>> CollectMacOsAsync(CollectionContext context, DateTimeOffset start, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, Id,
            "RAM: macOS physical RAM image NOT supported on Apple Silicon — SIP + Secure Boot + kext deprecation " +
            "leave no user-loadable memory driver (OSXPmem is dead). This matches industry (Volexity Surge, " +
            "Cellebrite Digital Collector also fall back to logical state). Emitting an honest unsupported fact + " +
            "the logical volatile-state collection; NO kext attempted, NO fake image (LOCKED).");

        var unsupported = new AcquireOutcome(HostOs.MacOS,
            Mechanism: "none — physical RAM image not supported on Apple Silicon (SIP/Secure Boot; OSXPmem dead)",
            Format: "n/a", DriverOrModuleLoaded: false, Degraded: true,
            DegradedReason: "physical RAM image not supported on this platform (Apple Silicon)");

        var facts = new List<Fact> { ManifestFact(unsupported, start, DateTimeOffset.UtcNow, context.OutputDirectory) };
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
            "(per-kernel-build burden). No LiME module was loaded.");

        return await MemoryAcquirerRunner.AcquireAsync(Id, LinuxSpec(), context, ct);
    }

    /// <summary>
    /// The Linux acquirer, chosen from the RUNNING process architecture rather than assumed.
    ///
    /// Linux targets are not all x86-64: ARM64 servers, Apple-Silicon VMs and SBCs are ordinary
    /// evidence now. Shipping only the x86-64 AVML meant RAM acquisition could never work on any of
    /// them — the ELF simply will not exec — and the failure surfaced as a generic spawn error rather
    /// than "wrong architecture", which is the least useful thing it could say. Upstream AVML v0.20.0
    /// publishes both builds, so both are vendored and the right one is picked here.
    ///
    /// An architecture with no vendored build returns a spec naming a resource that does not exist;
    /// the runner already treats an unprovisioned acquirer as a disclosed skip, so an armv6/riscv host
    /// degrades honestly instead of throwing.
    /// </summary>
    internal static AcquirerSpec LinuxSpec()
    {
        // The acquirer must match the ARCHITECTURE OF THE MACHINE BEING IMAGED, which is the machine
        // this process runs on — so ProcessArchitecture, not OSArchitecture: a 32-bit process on a
        // 64-bit kernel must still get a binary it can actually exec.
        var arm = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture
            is System.Runtime.InteropServices.Architecture.Arm64;
        var binaryName = arm ? "avml-aarch64" : "avml";

        return new(
            HostOs.Linux,
            Mechanism: $"AVML (MIT) — userspace /proc/kcore→/dev/crash→/dev/mem, no kernel module; " +
                       $"{(arm ? "aarch64" : "x86-64")} build selected for this host",
            Format: "LiME",
            EmbeddedResourceName: $"ForenSight.Modules.Resources.{binaryName}",
            SidecarRelativePath: Path.Combine("acquirers", binaryName),
            ImageFileName: $"memory-{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZ}.lime",
            LoadsKernelCode: false,
            SupportsCompression: true, // AVML --compress writes compressed LiME (snappy)
            // `avml acquire [--compress] <dest>` — verified against the vendored v0.20.0 binary's own
            // `acquire --help` on a real ARM64 Linux host, 2026-08-16.
            //
            // This was `[--compress] <dest>` with no subcommand, which AVML v0.20.0 rejects outright:
            // `error: unrecognized subcommand '<dest>'`, exit 2. So Linux RAM capture could not have
            // worked on EITHER architecture — the arch fix exposed it, it is not caused by it. Exactly
            // the WinPmem args bug again (`--format raw -o` → `acquire <dest>`, fixed 15 Aug): a
            // vendored acquirer's CLI is a contract with a THIRD-PARTY binary, and nothing in this
            // repo's tests can catch it drifting. Only running the real binary can.
            BuildArgs: (dest, compress) => compress
                ? new[] { "acquire", "--compress", dest }
                : new[] { "acquire", dest });
    }

    // ---- Windows: vendored WinPmem (own signed .sys driver) → raw; absent-skip -----------------

    private async Task<AcquireOutcome> AcquireWindowsAsync(CollectionContext context, CancellationToken ct) =>
        await MemoryAcquirerRunner.AcquireAsync(Id, WindowsSpec(), context, ct);

    internal static AcquirerSpec WindowsSpec() =>
        new(
            HostOs.Windows,
            Mechanism: "WinPmem (Apache-2.0) — own signed .sys driver, SCM-loaded (kernel-mode physical read)",
            Format: "raw",
            EmbeddedResourceName: "ForenSight.Modules.Resources.winpmem.exe",
            SidecarRelativePath: Path.Combine("acquirers", "winpmem.exe"),
            ImageFileName: $"memory-{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZ}.raw",
            LoadsKernelCode: true,
            // WinPmem raw output is uncompressed — so the capacity check will hard-refuse (never
            // start-and-fail) if a raw image won't fit, rather than promising a compression WinPmem
            // raw can't do (AFF4 compresses, but Q2 LOCKED Windows=raw). ponytail: wire AFF4+compress
            // if on-scene space pressure demands it — §17 provisioning round.
            SupportsCompression: false,
            // `winpmem.exe acquire <dest>` — verified against the embedded binary's own `help acquire` on a real Windows host 2026-08-15; it is subcommand-based and has NO --format or top-level -o flag, so the previous args made every Windows capture fail with "unknown long flag '--format'".
            BuildArgs: (dest, _) => new[] { "acquire", dest });

    // ---- neutral manifest fact (the §0.2/§4 fact shape; carries every field the report-frontend
    // round needs — filename + output-relative path for a <a download> link, format, byte count,
    // both hashes, acquire window, elevation, degradation, mechanism, and a short disclosure line) --

    // internal (not private): lets tests construct a synthetic AcquireOutcome (a successful
    // capture, or a PartialDumps minidump outcome) and assert the full manifest field-shape
    // directly — no real host can produce a successful capture (no AVML/WinPmem binary matches
    // this dev machine's arch), so this is the only way to test the report-contract field set.
    internal Fact ManifestFact(AcquireOutcome o, DateTimeOffset start, DateTimeOffset end, string outputDir)
    {
        var (physicalRamBytes, ramSource) = RamCapacityCheck.ProbePhysicalRam();
        return new(Id, "RAM Capture Manifest", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["os"] = o.Os.ToString(),
                ["mechanism"] = o.Mechanism,
                ["driver_or_module_loaded"] = o.DriverOrModuleLoaded ? "true" : "false",
                ["format"] = o.Format,
                ["physical_ram_bytes"] = physicalRamBytes.ToString(),
                ["physical_ram_source"] = ramSource,
                ["destination_path"] = o.DestinationPath,
                ["filename"] = o.DestinationPath is null ? null : Path.GetFileName(o.DestinationPath),
                // Path RELATIVE to --output so report.html (written to the same folder) can offer a
                // `<a href="./<image>" download>` link (§6 Q5 report correction).
                ["relative_path"] = o.DestinationPath is null ? null : Path.GetRelativePath(outputDir, o.DestinationPath),
                ["byte_count"] = o.ByteCount?.ToString(),
                ["sha256"] = o.Sha256,
                ["md5"] = o.Md5,
                ["acquire_start_utc"] = start.ToString("O"),
                ["acquire_end_utc"] = end.ToString("O"),
                ["elevated"] = Environment.IsPrivilegedProcess ? "true" : "false",
                ["degraded"] = o.Degraded ? "true" : "false",
                ["degraded_reason"] = o.DegradedReason,
                ["partial_dumps"] = o.PartialDumps is { Count: > 0 } d ? string.Join("; ", d) : null,
                ["footprint_disclosure"] = FootprintDisclosure(o),
            });
    }

    private static string FootprintDisclosure(AcquireOutcome o) => o.Degraded
        ? $"DEGRADED — {o.DegradedReason}"
        : $"{o.Mechanism}; image written to external media + hashed over the persisted file (SHA-256/MD5); " +
          $"{(o.DriverOrModuleLoaded ? "kernel code was loaded on the target" : "no kernel module loaded")}.";
}
