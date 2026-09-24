using System.Reflection;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Self-checks for Gateway #7 Per-OS RAM Acquisition (docs/gateways/ram-acquisition.md, Option C)
/// at the module-dispatch level: the §6 Q6 opt-in gate, runtime OS gating, the honest
/// "acquirer not provisioned" degrade on Windows/Linux (the real state of every host right now —
/// no AVML/WinPmem binary is checked into this repo), and the macOS honest-unsupported physical
/// path + real §8.2 logical volatile-state collection (this dev host IS Apple Silicon, so that
/// branch is hardware-verified, not a fixture).
/// </summary>
public sealed class RamAcquisitionModuleTests
{
    /// <summary>
    /// #7-6 — Linux ships on two architectures now. The x86-64 AVML simply will not exec on ARM64, so
    /// picking the acquirer by architecture is what makes RAM acquisition possible there at all. Both
    /// builds must also be pinned in the SIGNED acquirer manifest: it verifies by FILE NAME, so an
    /// unlisted binary is refused at exec time (fail-closed) and the feature would look broken.
    /// </summary>
    [Fact]
    public void Linux_acquirer_matches_the_running_architecture_and_is_pinned_in_the_signed_manifest()
    {
        var spec = RamAcquisitionModule.LinuxSpec();
        var expected = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture
            is System.Runtime.InteropServices.Architecture.Arm64 ? "avml-aarch64" : "avml";

        Assert.Equal($"ForenSight.Modules.Resources.{expected}", spec.EmbeddedResourceName);
        Assert.EndsWith(expected, spec.SidecarRelativePath);

        // The manifest is an embedded resource; read it directly rather than through the internal
        // verifier so this test states plainly WHICH names are pinned.
        using var stream = typeof(RamAcquisitionModule).Assembly
            .GetManifestResourceStream("ForenSight.Modules.Resources.forensight-acquirers.manifest");
        Assert.NotNull(stream);
        var manifest = new StreamReader(stream!).ReadToEnd();
        Assert.Contains("\"avml\"", manifest);
        Assert.Contains("\"avml-aarch64\"", manifest);
    }

    /// <summary>
    /// The Windows acquirer is ForenRam, ForenSight's own driver (native/winram), resolved from the USB
    /// sidecar. The Windows kernel binary cannot be produced by the macOS/Linux .NET build, so the spec
    /// must name a resource that can never resolve — that sentinel is what makes ResolveAcquirer fall
    /// through to the sidecar. If someone points EmbeddedResourceName at a real resource without also
    /// wiring the Windows build into the .csproj, capture silently stops reaching the sidecar copy.
    /// </summary>
    [Fact]
    public void Windows_acquirer_is_forenram_sidecar_resolved_and_arch_selected()
    {
        var spec = RamAcquisitionModule.WindowsSpec();
        var expected = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture
            == System.Runtime.InteropServices.Architecture.Arm64
                ? "forenram_arm64.exe"
                : "forenram_x64.exe";

        Assert.EndsWith(expected, spec.SidecarRelativePath);
        Assert.StartsWith("acquirers", spec.SidecarRelativePath);
        Assert.Null(typeof(RamAcquisitionModule).Assembly.GetManifestResourceStream(spec.EmbeddedResourceName));

        // Amendment 1's mislabel: the old string asserted a licence AND a signer AND signed-driver
        // provenance for a third-party binary none of them were verified for. ForenRam is ours, so the
        // claim is now legitimate.
        Assert.DoesNotContain("Apache", spec.Mechanism);
        Assert.DoesNotContain("WinPmem", spec.Mechanism);
        Assert.DoesNotContain("DumpIt", spec.Mechanism);

        // x64 was an UNVERIFIED platform until 2026-09-13, when the capture was run end to end on a
        // real Windows 11 x64 host (see native/winram/TODO.md). The caveat is gone because the thing it
        // warned about was done — so this now guards the opposite direction: the claim must name BOTH
        // architectures and must never silently regress to claiming only one.
        Assert.DoesNotContain("NOT yet verified", spec.Mechanism);
        Assert.Contains("ARM64", spec.Mechanism);
        Assert.Contains("x64", spec.Mechanism);

        // Raw, not a crash dump — the file extension and the declared format must agree.
        Assert.EndsWith(".raw", spec.ImageFileName);
        Assert.Contains("file offset = physical address", spec.Format);

        // ForenRam never compresses, so the capacity check must budget the full image. Claiming
        // compression here would let a capture start that cannot finish.
        Assert.False(spec.SupportsCompression);

        // Pinned because this module has already shipped three arg arrays that made capture impossible
        // while every test stayed green — a wrong constant is the one failure mode tests CAN catch.
        // The compress flag is deliberately ignored: `forenram.exe dump <dest>` takes no format switch.
        Assert.Equal(new[] { "dump", "/tmp/x.raw" }, spec.BuildArgs("/tmp/x.raw", false));
        Assert.Equal(new[] { "dump", "/tmp/x.raw" }, spec.BuildArgs("/tmp/x.raw", true));
    }

    [Fact]
    public async Task OptIn_off_returns_zero_facts_and_discloses_the_skip()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var module = new RamAcquisitionModule();

        var facts = await module.CollectAsync(Context(target, output, sidecar, footprint, HostOsDetector.Current, captureRam: false), CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("capture NOT run") && e.Detail.Contains("opt-in only"));
    }

    [Fact]
    public async Task Unsupported_host_returns_empty_before_any_opt_in_check_or_disclosure()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var module = new RamAcquisitionModule();

        // Even with the flag ON, an unsupported host (HostOs.Unknown isn't in SupportedOs) must
        // short-circuit to empty before ever touching the opt-in/disclosure logic — same runtime
        // OS-gating precedent as every other collector module (§4).
        var facts = await module.CollectAsync(Context(target, output, sidecar, footprint, HostOs.Unknown, captureRam: true), CancellationToken.None);

        Assert.Empty(facts);
        Assert.Empty(footprint.Snapshot());
    }

    [Fact]
    public async Task Windows_with_no_operator_provisioned_dumpit_degrades_as_an_honest_disclosed_skip()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory(); // no acquirers/ — the NORMAL Windows state now
        var footprint = new FootprintLog();
        var module = new RamAcquisitionModule();

        // Off-Windows only: this also proves the §8.3 minidump fallback is Windows-runtime-gated. On a
        // real Windows host the fallback legitimately fires, which is a VM-verification item, not this test.
        if (OperatingSystem.IsWindows())
            return;

        var facts = await module.CollectAsync(Context(target, output, sidecar, footprint, HostOs.Windows, captureRam: true), CancellationToken.None);

        var manifest = Assert.Single(facts, f => f.SubArtifact == "RAM Capture Manifest");
        Assert.Equal("true", manifest.Fields["degraded"]);
        Assert.Equal("false", manifest.Fields["driver_or_module_loaded"]);
        Assert.Contains("not provisioned", manifest.Fields["degraded_reason"]);
        Assert.DoesNotContain("PARTIAL", manifest.Fields["mechanism"]!); // minidump path never entered off-Windows
        Assert.Null(manifest.Fields["partial_dumps"]);
        Assert.Null(manifest.Fields["destination_path"]);
        Assert.Null(manifest.Fields["sha256"]);
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));

        // Nothing was extracted: ForenRam is a Windows kernel binary the .NET build cannot produce, so
        // it is not embedded. The disclosure must say WHY an absent Windows acquirer is expected, and
        // must still name the manifest-pinning step that a sidecar copy alone does not satisfy.
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("extracted the"));
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("not provisioned") && e.Detail.Contains("normal EXPECTED state") &&
            e.Detail.Contains("ForenRam") && e.Detail.Contains("SEPARATE PROVISIONING STEP"));
    }

    [Fact]
    public async Task Linux_forced_extracts_embedded_avml_but_cannot_exec_on_this_host_degrades_honestly()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var module = new RamAcquisitionModule();

        // Embedded AVML is a Linux x86-64 ELF — extracts but cannot exec on macOS arm64 → honest degrade.
        var facts = await module.CollectAsync(Context(target, output, sidecar, footprint, HostOs.Linux, captureRam: true), CancellationToken.None);

        var manifest = Assert.Single(facts, f => f.SubArtifact == "RAM Capture Manifest");
        Assert.Equal("true", manifest.Fields["degraded"]);
        Assert.Equal("false", manifest.Fields["driver_or_module_loaded"]);
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("not provisioned"));

        if (PredictRealSpec(output.Path, RamAcquisitionModule.LinuxSpec()).Verdict == CapacityVerdict.HardRefuse)
            Assert.Contains("insufficient destination free space", manifest.Fields["degraded_reason"]);
        else
        {
            Assert.Contains("run failed", manifest.Fields["degraded_reason"]);
            Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("extracted the"));
        }
    }

    [Fact]
    public async Task Real_acquirer_spec_extracts_verifies_and_purges_regardless_of_this_host_free_space()
    {
        // Linux only: the Windows spec has no embedded binary to extract at all now (amendment 3), so
        // its "absent acquirer" path is covered by the disclosed-skip test above instead.
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var ctx = Context(target, output, sidecar, footprint, HostOs.Linux, captureRam: true);
        var spec = RamAcquisitionModule.LinuxSpec();
        var roomy = new CapacityDecision(CapacityVerdict.OkUncompressed, 1024, 1L << 40, 512);

        var outcome = await MemoryAcquirerRunner.AcquireAsync(
            "crossplatform.ramacquisition", spec, ctx, CancellationToken.None, forcedCapacity: roomy);

        Assert.True(outcome.Degraded);
        Assert.False(outcome.DriverOrModuleLoaded); // a FAILED capture never claims a kernel load
        Assert.Null(outcome.DestinationPath);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("extracted the") && e.Detail.Contains("sha256="));
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("not provisioned"));
        Assert.DoesNotContain("self-integrity", outcome.DegradedReason ?? "");

        Assert.Contains("run failed", outcome.DegradedReason);
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
    }

    private static CapacityDecision PredictRealSpec(string outputDir, AcquirerSpec spec) =>
        RamCapacityCheck.Decide(
            RamCapacityCheck.ProbePhysicalRam().Bytes,
            RamCapacityCheck.AvailableFreeBytes(outputDir),
            spec.SupportsCompression);

    [Fact]
    public void Embedded_avml_resources_resolve_and_no_windows_acquirer_is_embedded_at_all()
    {
        // Sanity guard for the whole "extraction of a real binary" risk: if the embedded resource were
        // ever accidentally swapped for a 0-byte/stub placeholder, every extract-then-fail test above
        // would still pass for the wrong reason (exec fails either way). Pinning a realistic minimum
        // size (1 MiB) catches that silently-wrong state.
        var asm = Assembly.GetAssembly(typeof(RamAcquisitionModule))!;
        foreach (var name in new[] { "avml", "avml-aarch64" })
        {
            using var s = asm.GetManifestResourceStream($"ForenSight.Modules.Resources.{name}");
            Assert.NotNull(s);
            Assert.True(s!.Length > 1024 * 1024, $"embedded {name} is only {s.Length} bytes — looks like a placeholder.");
        }

        // Amendment 1/3: ForenSight redistributes NO Windows memory acquirer and no third-party kernel
        // driver. The winpmem.exe that used to live here was a Binalyze-signed, cert-expired driver
        // shipped under an unsubstantiated "Apache-2.0" claim. Nothing .exe-shaped may be embedded.
        Assert.DoesNotContain(asm.GetManifestResourceNames(), n => n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(HostOs.MacOS, "Live Memory")]
    [InlineData(HostOs.Windows, "RAM Capture")]
    [InlineData(HostOs.Linux, "RAM Capture")]
    [InlineData(HostOs.Unknown, "RAM Capture")]
    public void ResolveDisplayName_labels_macOS_as_volatile_memory_and_every_other_os_as_ram_acquisition(HostOs os, string expected)
    {
        // DisplayName itself takes no parameter (ICollectorModule contract) and reads the
        // process-wide HostOsDetector.Current, which is fixed for the life of this test run — so
        // the pure ResolveDisplayName(HostOs) is the only way to exercise the Windows/Linux/Unknown
        // branches on a single (macOS) dev host, per docs/gateways/ram-acquisition.md §6 Q3.
        Assert.Equal(expected, RamAcquisitionModule.ResolveDisplayName(os));
    }

    [Fact]
    public void DisplayName_property_is_wired_to_the_real_HostOsDetector_signal()
    {
        // Links the pure helper back to the actual property so a future refactor can't silently
        // decouple them (e.g. hardcoding a different literal in one place but not the other).
        Assert.Equal(RamAcquisitionModule.ResolveDisplayName(HostOsDetector.Current), new RamAcquisitionModule().DisplayName);
    }

    [Fact]
    public void ManifestFact_carries_the_full_report_contract_field_set_for_a_successful_capture()
    {
        // No real host in this build can produce a SUCCESSFUL capture (no AVML/WinPmem binary
        // matches this dev machine's arch), so the success-shape of the manifest fact is otherwise
        // completely untested end-to-end. Constructs the AcquireOutcome MemoryAcquirerRunner would
        // return on a real successful run and asserts every field the report contract
        // (src/report-template/src/modules/ram-manifest.js) reads.
        using var output = new TempDirectory();
        var module = new RamAcquisitionModule();
        var imagePath = Path.Combine(output.Path, "memory-20260724T120000Z.lime");
        var outcome = new AcquireOutcome(
            HostOs.Linux, Mechanism: "AVML (MIT) — userspace, no kernel module", Format: "LiME",
            DriverOrModuleLoaded: false, Degraded: false,
            DestinationPath: imagePath, ByteCount: 123456, Sha256: "deadbeef", Md5: "cafebabe");
        var start = new DateTimeOffset(2026, 7, 24, 12, 0, 0, TimeSpan.Zero);
        var end = start.AddMinutes(3);

        var fact = module.ManifestFact(outcome, start, end, output.Path);

        Assert.Equal("crossplatform.ramacquisition", fact.ModuleId);
        Assert.Equal("RAM Capture Manifest", fact.SubArtifact);
        Assert.Equal(FactClassification.SystemContextMetric, fact.Classification);
        Assert.Null(fact.Severity); // collectors never score (§0.1)

        var f = fact.Fields;
        Assert.Equal("Linux", f["os"]);
        Assert.Equal(outcome.Mechanism, f["mechanism"]);
        Assert.Equal("false", f["driver_or_module_loaded"]);
        Assert.Equal("LiME", f["format"]);
        Assert.Equal(imagePath, f["destination_path"]);
        Assert.Equal("memory-20260724T120000Z.lime", f["filename"]);
        Assert.Equal("memory-20260724T120000Z.lime", f["relative_path"]); // image sits directly under outputDir
        Assert.Equal("123456", f["byte_count"]);
        Assert.Equal("deadbeef", f["sha256"]);
        Assert.Equal("cafebabe", f["md5"]);
        Assert.Equal(start.ToString("O"), f["acquire_start_utc"]);
        Assert.Equal(end.ToString("O"), f["acquire_end_utc"]);
        Assert.Equal(Environment.IsPrivilegedProcess ? "true" : "false", f["elevated"]);
        Assert.Equal("false", f["degraded"]);
        Assert.Null(f["degraded_reason"]);
        Assert.Null(f["partial_dumps"]);
        Assert.Contains("no kernel module loaded", f["footprint_disclosure"]);
        Assert.Matches(@"^[1-9][0-9]*$", f["physical_ram_bytes"]);
        Assert.True(RamCapacityCheck.IsPlausible(long.Parse(f["physical_ram_bytes"]!)));
        Assert.False(string.IsNullOrWhiteSpace(f["physical_ram_source"]));
    }

    [Fact]
    public void ManifestFact_degraded_outcome_nulls_every_capture_only_field()
    {
        using var output = new TempDirectory();
        var module = new RamAcquisitionModule();
        var outcome = new AcquireOutcome(
            HostOs.Windows, Mechanism: "WinPmem", Format: "raw", DriverOrModuleLoaded: false, Degraded: true,
            DegradedReason: "acquirer run failed: exit 1");
        var start = DateTimeOffset.UtcNow;

        var fact = module.ManifestFact(outcome, start, start, output.Path);

        Assert.Equal("true", fact.Fields["degraded"]);
        Assert.Equal("acquirer run failed: exit 1", fact.Fields["degraded_reason"]);
        Assert.Null(fact.Fields["destination_path"]);
        Assert.Null(fact.Fields["filename"]);
        Assert.Null(fact.Fields["relative_path"]);
        Assert.Null(fact.Fields["byte_count"]);
        Assert.Null(fact.Fields["sha256"]);
        Assert.Null(fact.Fields["md5"]);
        Assert.Null(fact.Fields["partial_dumps"]);
        Assert.Equal("DEGRADED — acquirer run failed: exit 1", fact.Fields["footprint_disclosure"]);
    }

    [Fact]
    public void ManifestFact_carries_partial_dumps_and_kernel_loaded_disclosure_for_the_minidump_consolation()
    {
        using var output = new TempDirectory();
        var module = new RamAcquisitionModule();
        var dumps = new[] { "lsass(660) → minidump-lsass-660.dmp sha256=deadbeef" };
        var outcome = MemoryAcquirerRunner.BuildMinidumpOutcome("WinPmem driver blocked by HVCI/VBS", dumps);
        var start = DateTimeOffset.UtcNow;

        var fact = module.ManifestFact(outcome, start, start, output.Path);

        Assert.Equal("lsass(660) → minidump-lsass-660.dmp sha256=deadbeef", fact.Fields["partial_dumps"]);
        Assert.Equal("true", fact.Fields["degraded"]);
        Assert.Null(fact.Fields["destination_path"]); // a partial minidump is many files, never one image
        Assert.Null(fact.Fields["byte_count"]);
        Assert.Null(fact.Fields["sha256"]);
    }

    [Fact]
    public void ManifestFact_discloses_kernel_code_loaded_when_driver_or_module_loaded_is_true()
    {
        using var output = new TempDirectory();
        var module = new RamAcquisitionModule();
        var outcome = new AcquireOutcome(
            HostOs.Windows, Mechanism: "WinPmem", Format: "raw", DriverOrModuleLoaded: true, Degraded: false,
            DestinationPath: Path.Combine(output.Path, "memory.raw"), ByteCount: 10, Sha256: "a", Md5: "b");

        var fact = module.ManifestFact(outcome, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, output.Path);

        Assert.Equal("true", fact.Fields["driver_or_module_loaded"]);
        Assert.Contains("kernel code was loaded on the target", fact.Fields["footprint_disclosure"]);
    }

    [Fact]
    public async Task MacOs_real_run_emits_the_honest_unsupported_manifest_and_real_82_logical_facts()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var module = new RamAcquisitionModule();

        var facts = await module.CollectAsync(Context(target, output, sidecar, footprint, HostOsDetector.Current, captureRam: true), CancellationToken.None);

        if (HostOsDetector.Current != HostOs.MacOS)
            return; // this assertion only makes sense on the real hardware-verified OS (this dev host)

        var manifest = Assert.Single(facts, f => f.SubArtifact == "RAM Capture Manifest");
        Assert.Equal("MacOS", manifest.Fields["os"]);
        Assert.Contains("a physical memory image is not supported on this hardware", manifest.Fields["mechanism"]);
        Assert.Equal("true", manifest.Fields["degraded"]);
        Assert.Equal("false", manifest.Fields["driver_or_module_loaded"]);
        Assert.Contains("not supported on this platform", manifest.Fields["degraded_reason"]);
        Assert.Null(manifest.Fields["destination_path"]);

        // The §8.2 logical volatile-state collector is the macOS DELIVERABLE and is real on this
        // Apple-Silicon host — these facts must come from an actual vm_stat/memory_pressure/
        // sysctl/system_profiler run, not a stub.
        Assert.Contains(facts, f => f.SubArtifact == "Memory Statistics");

        // §0.1: collectors never score.
        Assert.All(facts, f => Assert.Null(f.Severity));

        // No physical image file — the macOS path never writes anything under --output.
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
    }

    // ---- helpers ----

    /// <summary>
    /// D2 — the acquirer probe on the opt-out path. RAM capture is the ONE capability the footprint could
    /// not attest (attesting it "properly" means a real multi-GB capture), so a bundle could ship an
    /// acquirer that VerifyDigest would refuse on-scene and still pass the release gate. Forcing HostOs
    /// .Linux resolves the EMBEDDED avml for this host's architecture — real binary, real signed manifest,
    /// so this drives the present-and-verified branch that macOS's own branch never reaches.
    /// </summary>
    [Fact]
    public async Task OptOut_probes_the_real_acquirer_against_the_signed_manifest_without_acquiring()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();

        var facts = await new RamAcquisitionModule().CollectAsync(
            Context(target, output, sidecar, footprint, HostOs.Linux, captureRam: false), CancellationToken.None);

        var expected = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture
            is System.Runtime.InteropServices.Architecture.Arm64 ? "avml-aarch64" : "avml";
        var probe = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("RAM: acquirer probe"));
        Assert.Contains($"'{expected}' for Linux is PRESENT", probe.Detail);
        Assert.Contains("signed-manifest verification PASSED", probe.Detail);
        Assert.Matches("sha256=[0-9a-f]{64}", probe.Detail);

        // A probe is not a capture: no fact, no image, no extracted binary, nothing written anywhere.
        Assert.Empty(facts);
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
        Assert.Empty(Directory.GetFileSystemEntries(sidecar.Path));
    }

    /// <summary>
    /// The probe must FAIL CLOSED. A probe that only ever reports success is not a gate — it would wave
    /// through exactly the tampered/stale-manifest bundle D2 exists to catch.
    /// </summary>
    [Fact]
    public async Task Probe_reports_FAILED_when_the_acquirer_digest_does_not_match_the_signed_manifest()
    {
        using var sidecar = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "acquirers"));
        // 'avml' IS pinned in the shipped manifest, so wrong bytes under that name are a swapped resource.
        await File.WriteAllTextAsync(Path.Combine(sidecar.Path, "acquirers", "avml"), "not the real avml");

        var detail = await MemoryAcquirerRunner.ProbeAcquirerAsync(
            SidecarOnlySpec("acquirers/avml"), sidecar.Path, CancellationToken.None);

        Assert.Contains("is PRESENT", detail);
        Assert.Contains("signed-manifest verification FAILED", detail);
        Assert.Contains("SWAPPED RESOURCE", detail);
    }

    [Fact]
    public async Task Probe_reports_an_ABSENT_acquirer_rather_than_claiming_verification()
    {
        using var sidecar = new TempDirectory(); // no acquirers/ at all

        var detail = await MemoryAcquirerRunner.ProbeAcquirerAsync(
            SidecarOnlySpec("acquirers/avml"), sidecar.Path, CancellationToken.None);

        Assert.Contains("is ABSENT", detail);
        Assert.DoesNotContain("verification PASSED", detail);
        Assert.Contains("disclosed skip", detail);
    }

    [Fact]
    public async Task MacOs_optout_probe_states_no_acquirer_exists_by_design()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();

        await new RamAcquisitionModule().CollectAsync(
            Context(target, output, sidecar, footprint, HostOs.MacOS, captureRam: false), CancellationToken.None);

        var probe = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("RAM: acquirer probe"));
        Assert.Contains("n/a by design", probe.Detail);
        Assert.Contains("no macOS RAM acquirer exists in the approved gateways", probe.Detail);
    }

    // A spec whose embedded name can never resolve, so the probe falls through to the sidecar copy.
    private static AcquirerSpec SidecarOnlySpec(string sidecarRelativePath) => new(
        HostOs.Linux, "probe fixture", "LiME",
        EmbeddedResourceName: "ForenSight.Modules.Resources.__no_such_embedded_acquirer__",
        SidecarRelativePath: sidecarRelativePath,
        ImageFileName: "unused.lime", LoadsKernelCode: false, SupportsCompression: false,
        BuildArgs: (dest, _) => new[] { "acquire", dest });

    private static CollectionContext Context(
        TempDirectory target, TempDirectory output, TempDirectory sidecar, FootprintLog footprint, HostOs os, bool captureRam) =>
        new()
        {
            TargetPath = target.Path,
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = sidecar.Path,
            HostOs = os,
            CaptureRamOptIn = captureRam,
        };
}
