using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Per-OS RAM Acquisition / Physical Memory Capture — Gateway Review #7
/// (docs/decisions/ram-acquisition.md), USER-APPROVED 2026-07-24, Option C (vendored-acquirer
/// orchestration), Q1–Q8 LOCKED. HIGH-RISK, individually gated. COLLECTOR-type, CAPTURE-ONLY (Q7):
/// it emits a binary artifact (the memory image, on external media) plus NEUTRAL manifest facts —
/// no verdict, no scoring, no dump parsing (all deferred to Lab / a future §8-analysis gateway).
///
/// This is the ONE module that cannot be zero-footprint on the target (Windows driver load / LiME
/// module load), so §4 honest footprint disclosure is its GOVERNING pillar. The deliverable image is
/// The image is written to the operator's <c>--output</c> destination — normally the ForenSight USB
/// stick, which is the designed deployment. Whether that is off-target is CHECKED AND DISCLOSED per
/// run rather than asserted: an operator testing the tool on their own machine legitimately writes to
/// the same volume they are scanning, so this is a warning, not a refusal (§4).
/// Opt-in ONLY (Q6): runs solely when <see cref="CollectionContext.CaptureRamOptIn"/> is set
/// (CLI --capture-ram / GUI scan-config checkbox) — NEVER in the default fast pass. Per-OS (Option C):
/// Linux = vendored AVML (userspace, no module) → LiME; Windows = ForenRam, ForenSight's OWN driver
/// on the USB sidecar (its own kernel-mode driver) → Microsoft crash dump, never embedded (amendment 3);
/// macOS = NO physical image (Apple Silicon ceiling) — the deliverable is the §8.2 logical
/// volatile-state collector, with an honest "physical unsupported" fact. Only AVML is embedded (see
/// the .csproj); the acquirer writes its image file directly to the off-target destination and we hash
/// the persisted file (§6 Q4) — on Linux always, on Windows only when ForenRam's in-stream digest is absent or mismatched. AVML's builds are Linux x86-64/aarch64, so on this macOS arm64 dev host
/// the Linux path extracts-then-fails-to-exec and degrades honestly, and Windows degrades as an honest
/// "acquirer not provisioned" until the ForenRam build is placed on the sidecar; the macOS path is real
/// here. On Windows a blocked full capture falls back to a clearly-labeled PARTIAL §8.3 process minidump.
/// </summary>
public sealed class RamAcquisitionModule : ICollectorModule
{
    // A physical image writes GBs and must be taken before siblings disturb memory; macOS is logical-only.
    public ModuleLoad LoadFor(CollectionContext context) =>
        context.CaptureRamOptIn && context.HostOs != HostOs.MacOS ? ModuleLoad.VolatileFirst | ModuleLoad.BulkOutput : ModuleLoad.None;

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

    internal static string ResolveDisplayName(HostOs os) => os == HostOs.MacOS ? "Live Memory" : "RAM Capture";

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
                "Memory (RAM) was not captured because --capture-ram was not set. RAM acquisition is opt-in only: it is " +
                "slow (multi-GB), loads a kernel driver/module on Windows/Linux, and needs a capacity-checked " +
                "external destination, so it never runs in the default fast pass.");

            // D2: attest the acquirer WITHOUT acquiring. Capture is the one capability the footprint could
            // not prove, so a bundle shipped with an unpinned, tampered or wrong-arch acquirer passed the
            // release gate and failed silently on-scene. The probe reads and hashes only.
            context.Footprint.Record(FootprintKind.Other, Id, await ProbeAcquirerAsync(context, cancellationToken));
            return Array.Empty<Fact>();
        }

        context.Footprint.Record(FootprintKind.Other, Id,
            $"A memory (RAM) capture was attempted on {context.HostOs}. Snapshot timestamp = {DateTimeOffset.UtcNow:O}. A memory " +
            "image is a point-in-time snapshot of a live machine — not reproducible by design (non-repro note).");

        var start = DateTimeOffset.UtcNow;
        switch (context.HostOs)
        {
            case HostOs.MacOS:
                return await CollectMacOsAsync(context, start, cancellationToken);
            case HostOs.Linux:
            {
                var outcome = await AcquireLinuxAsync(context, cancellationToken);
                ScheduleKeyScan(context, outcome, cancellationToken);
                return new List<Fact> { ManifestFact(outcome, start, DateTimeOffset.UtcNow, context.OutputDirectory) };
            }
            case HostOs.Windows:
            {
                var outcome = await AcquireWindowsAsync(context, cancellationToken);
                ScheduleKeyScan(context, outcome, cancellationToken);
                return new List<Fact> { ManifestFact(outcome, start, DateTimeOffset.UtcNow, context.OutputDirectory) };
            }
            default:
                return Array.Empty<Fact>();
        }
    }

    // Gateway #29: the key and pattern scan reads the finished image once, beside sibling modules (the image is already taken, so they can no longer disturb it).
    private void ScheduleKeyScan(CollectionContext context, AcquireOutcome outcome, CancellationToken ct)
    {
        if (!context.ScanMemoryKeysOptIn) return;
        if (outcome.Degraded || outcome.DestinationPath is null || outcome.Sha256 is null)
        {
            context.Footprint.Record(FootprintKind.Other, Id, "The memory key scan did not run because no complete, hashed memory image was written.");
            return;
        }
        var path = outcome.DestinationPath;
        var sha = outcome.Sha256;
        context.Footprint.Record(FootprintKind.Other, Id,
            "The memory key scan runs after the image is written and hashed, beside the other modules. It reads the image once, reads only the selected volume for key proof, and writes only to the report output folder.");
        context.Continuations.Enqueue((Id, DisplayName, Task.Run(() => MemKeys.MemoryKeyScanStage.RunAsync(Id, context, path, sha, ct), ct)));
    }

    // The acquirer attestation, resolved through the SAME per-OS spec the real capture path uses.
    private static Task<string> ProbeAcquirerAsync(CollectionContext context, CancellationToken ct) =>
        context.HostOs == HostOs.MacOS
            ? Task.FromResult(
                "RAM: acquirer check — n/a by design: no macOS RAM acquirer is provided. System Integrity Protection, " +
                "Secure Boot and kext deprecation leave no user-loadable memory driver on Apple Silicon. " +
                "The logical volatile-state collection runs instead.")
            : MemoryAcquirerRunner.ProbeAcquirerAsync(
                context.HostOs == HostOs.Windows ? WindowsSpec() : LinuxSpec(),
                context.SidecarBaseDirectory, ct);

    // ---- macOS: honest physical-unsupported fact + §8.2 logical volatile state (real) ----------

    private async Task<IReadOnlyList<Fact>> CollectMacOsAsync(CollectionContext context, DateTimeOffset start, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, Id,
            "A full memory (RAM) image cannot be taken on Apple Silicon Macs. SIP + Secure Boot + kext deprecation " +
            "leave no user-loadable memory driver (OSXPmem is dead). This matches industry (Volexity Surge, " +
            "Cellebrite Digital Collector also fall back to logical state). Emitting an honest unsupported artifact + " +
            "the logical volatile-state collection; no kext attempted, no fake image (locked).");

        context.Footprint.Record(FootprintKind.Other, Id,
            "Encryption keys were not searched for: macOS gives no physical memory image, and on Apple Silicon and T2 Macs the FileVault keys never leave the Secure Enclave.");

        var unsupported = new AcquireOutcome(HostOs.MacOS,
            Mechanism: "none — a physical memory image is not supported on this hardware and operating system",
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
            "On Linux, memory (RAM) is captured with AVML, without a kernel module. AVML reads /proc/kcore→/dev/crash→/dev/mem in userspace — the cleanest " +
            "full-memory capture method. The LiME .ko module-load path is a disclosed opt-in fallback for when AVML " +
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
            Mechanism: $"Engine: AVML userspace acquirer ({(arm ? "aarch64" : "x86-64")})\n" +
                       "Method: Physical memory read from /proc/kcore, /dev/crash or /dev/mem\n" +
                       "Kernel code: None loaded\n" +
                       "Integrity: SHA-256 and MD5 computed over the written image",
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

    // ---- Windows: ForenRam, ForenSight's own signed WDM driver (native/winram); absent-skip ----

    private async Task<AcquireOutcome> AcquireWindowsAsync(CollectionContext context, CancellationToken ct)
    {
        // Disclosed on EVERY Windows run, not once per build — loading kernel code into a seized host is
        // the single least-reversible thing ForenSight does, so it is stated every time it happens.
        context.Footprint.Record(FootprintKind.Other, Id,
            "On Windows, memory (RAM) is captured with ForenRam, ForenSight's own kernel-mode driver. It is not a third-party " +
            "acquirer. It makes no network connection of any kind, records no telemetry and writes no vendor " +
            "metadata file. What it does do to the target is affirmative and disclosed: the loader unpacks the " +
            "signed .sys it carries as a resource into its own off-target working directory, registers it as a " +
            "kernel service, starts it, captures, then stops the service, deregisters it and deletes the unpacked " +
            "driver. A registered-but-stopped service would be permanent residue, so deregistration is not " +
            "optional. Physical memory is read with MmCopyMemory(MM_COPY_MEMORY_PHYSICAL), the documented kernel " +
            "API for the job; every request is validated to lie wholly inside one range from " +
            "MmGetPhysicalMemoryRanges, so no MMIO or firmware-reserved hole is ever mapped. The image is raw " +
            "with FILE offset equal to physical address and holes zero-filled — the layout Volatility and " +
            "Rekall's raw layer expect — which means the image is as large as the highest physical address, not " +
            "as large as installed RAM. On hosts whose RAM does not start at 0 (ARM64 starts at 2 GiB) the image " +
            "is therefore larger than the pre-flight capacity estimate, so the acquirer re-checks free space " +
            "itself against the true image size and refuses before writing a byte rather than failing mid-capture. " +
            "FAT destinations are refused outright: a 4 GiB file cap would truncate the capture into a short " +
            "image that still looks valid. The same is true on x64 for a different reason — RAM starts at 0 " +
            "there, but the firmware's MMIO hole below 4 GiB pushes the top of RAM above the installed size: " +
            "an 8 GB host typically yields an image of about 11 GB. " +
            "unavoidable traces, disclosed rather than pretended away: (1) registering the kernel service " +
            "writes HKLM\\SYSTEM\\CurrentControlSet\\Services\\forenram. `sc delete` unlinks the key but the " +
            "cells remain recoverable in the SYSTEM hive and its .LOG1/.LOG2 transaction logs indefinitely, " +
            "and the hive's last-written timestamp advances — the SYSTEM hive is itself evidence, so this is " +
            "a permanent, forensically-recoverable modification to it, and an opposing examiner will find " +
            "'forenram' there; (2) merely executing the acquirer creates a Prefetch entry " +
            "(C:\\Windows\\Prefetch\\FORENRAM*.pf) on the target; (3) the driver load logs kernel image-load " +
            "ETW, a Microsoft-Windows-CodeIntegrity/Operational record, Sysmon Event 6 where present, and " +
            "will be seen — and probably alerted on — by any installed EDR, creating records on the target; " +
            "(4) a failed service start logs System Event ID 7000. None of these can be avoided by any tool " +
            "that loads a driver to read physical memory, ForenSight's or anyone else's.");

        // The image is as large as the HIGHEST physical address, holes included — on the ARM64 test
        // host, 6.44 GB for 4.29 GB of RAM, a 47% under-reserve if we budget installed RAM alone.
        // C# cannot enumerate physical ranges without loading the driver, which is exactly what the
        // pre-flight exists to avoid, so a fixed allowance is used here and the ACQUIRER's own exact
        // check (which runs before it writes a byte) stays authoritative.
        // ponytail: fixed 2 GiB allowance, sized from the observed ARM64 gap. Replace with a real
        // firmware-memory-map read if a host ever shows a larger hole below its first RAM range.
        return await MemoryAcquirerRunner.AcquireAsync(Id, WindowsSpec(), context, ct,
            imageOverRamBytes: 2L * 1024 * 1024 * 1024);
    }

    /// <summary>
    /// The Windows acquirer: ForenRam, ForenSight's own WDM kernel driver plus its loader, built from
    /// <c>native/winram</c>. Replaces the operator-provisioned Magnet DumpIt of Gateway #7 amendment 3.
    ///
    /// Because ForenSight now BUILDS this binary, the amendment-1 finding no longer applies: licence,
    /// signer and provenance are ours to state, and there is no vendor EULA the operator must accept.
    /// The driver is carried INSIDE the loader as an RCDATA resource, so the acquirer is ONE file — the
    /// runner resolves and copies exactly one binary out to its working directory, and a two-file
    /// acquirer would arrive with its driver missing.
    ///
    /// Selected on ProcessArchitecture. There is no x86 build: no x86 kernel driver is produced, and
    /// ForenSight ships only x64 and arm64 Windows binaries, so an x86 process is not a shape that occurs.
    /// </summary>
    internal static AcquirerSpec WindowsSpec()
    {
        // ProcessArchitecture, not OSArchitecture — a 32-bit process on a 64-bit kernel still needs a PE it can exec.
        var binaryName = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture
            == System.Runtime.InteropServices.Architecture.Arm64
                ? "forenram_arm64.exe"
                : "forenram_x64.exe";

        return new(
            HostOs.Windows,
            // One "Label: value" per line — the report renders these as a key/value list.
            Mechanism: $"Engine: ForenRam WDM kernel driver ({binaryName})\n" +
                       "Method: Physical memory acquisition via MmCopyMemory\n" +
                       "Memory mapping: Validated against MmGetPhysicalMemoryRanges\n" +
                       "Cleanup: Driver service deregistered and unpacked driver deleted after capture\n" +
                       "Integrity: SHA-256 and MD5 computed in-stream by the acquirer over the exact bytes written at each offset (holes as zeros), file length verified equal to hashed length; the file is re-read and hashed instead if no in-stream digest matching the file length is reported\n" +
                       "Note: Image size reflects the full physical address space, including MMIO ranges",
            // Raw, offset = physical address: the only layout Volatility/Rekall's raw layer can parse.
            Format: "raw (file offset = physical address, holes zero-filled)",
            // Still a never-resolving sentinel: the binary is built on Windows and cannot be produced by
            // the macOS/Linux .NET build, so it is not embedded as a resource yet. ResolveAcquirer misses
            // here and falls through to the sidecar, exactly as it did for DumpIt — no runner change.
            EmbeddedResourceName: "ForenSight.Modules.Resources.__no_embedded_windows_acquirer__",
            SidecarRelativePath: Path.Combine("acquirers", binaryName),
            ImageFileName: $"memory-{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZ}.raw",
            LoadsKernelCode: true,
            // ForenRam writes plain raw and never compresses, so the capacity check must budget for the
            // FULL image. Claiming compression here would let a capture start that cannot finish.
            SupportsCompression: false,
            // `forenram.exe dump <dest>`. The loader loads the driver, captures, and unloads it in one
            // invocation, so there is no separate load/unload step for the runner to get wrong. Pinned
            // here because this module has already shipped three wrong arg arrays (WinPmem
            // `--format raw -o`, AVML with no `acquire` subcommand, DumpIt with a `--` style) that made
            // capture impossible while every test stayed green.
            BuildArgs: (dest, _) => new[] { "dump", dest });
    }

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
        : "Memory image written to external media only; its SHA-256 and MD5 cover the complete image byte-for-byte as written to that file (how they were computed is in the Integrity line and the Scan Activity Log); " +
          (o.DriverOrModuleLoaded
              ? "kernel code was loaded on the target and its service removed after capture. The residual traces this leaves are listed in the Scan Integrity Scan Activity Log."
              : "no kernel module loaded.");
}
