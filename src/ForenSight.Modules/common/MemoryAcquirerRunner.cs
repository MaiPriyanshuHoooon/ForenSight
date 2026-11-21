using System.Diagnostics;
using System.Reflection;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>What the caller must know to locate, run, and disclose one vendored acquirer.</summary>
/// <param name="Os">Host OS this spec targets.</param>
/// <param name="Mechanism">Plain-language mechanism for the manifest/footprint (e.g. "AVML userspace /proc/kcore").</param>
/// <param name="Format">On-file format (e.g. "LiME", "raw").</param>
/// <param name="EmbeddedResourceName">Fully-qualified <see cref="EmbeddedResource"/> name to stream out, if embedded.</param>
/// <param name="SidecarRelativePath">USB-sidecar relative path (e.g. "acquirers/avml") to fall back to.</param>
/// <param name="ImageFileName">Destination image file name written under --output.</param>
/// <param name="LoadsKernelCode">True for a Windows .sys / LiME .ko path — an affirmative kernel-state change on the target.</param>
/// <param name="BuildArgs">Given the off-target destination PATH the acquirer should write to and whether to compress, produce the argument array (never a shell string).</param>
internal sealed record AcquirerSpec(
    HostOs Os,
    string Mechanism,
    string Format,
    string EmbeddedResourceName,
    string SidecarRelativePath,
    string ImageFileName,
    bool LoadsKernelCode,
    bool SupportsCompression,
    Func<string, bool, IReadOnlyList<string>> BuildArgs)
{
    /// <summary>The mechanism's "Engine:" line alone — for one-line footprint prose.</summary>
    public string Engine => Mechanism.Split('\n')[0] is var first && first.StartsWith("Engine: ", StringComparison.Ordinal) ? first[8..] : first;
}

/// <summary>Neutral outcome of one physical-capture attempt — the manifest fields (§0.2/§4).</summary>
/// <param name="PartialDumps">For the Windows §8.3 minidump degraded consolation only: the per-process dumps produced ("name(pid) → file sha256=…"). Null on every full-image path.</param>
internal sealed record AcquireOutcome(
    HostOs Os,
    string Mechanism,
    string Format,
    bool DriverOrModuleLoaded,
    bool Degraded,
    string? DegradedReason = null,
    string? DestinationPath = null,
    long? ByteCount = null,
    string? Sha256 = null,
    string? Md5 = null,
    IReadOnlyList<string>? PartialDumps = null);

/// <summary>
/// Embed-extract-run-purge orchestration for a physical-memory acquirer
/// (docs/gateways/ram-acquisition.md §4 Option C + §6.1, LOCKED). Resolves the acquirer from EITHER
/// an embedded resource OR the USB sidecar dir; if BOTH are absent this SKIPS WITH FULL DISCLOSURE —
/// an honest "acquirer not provisioned" degraded outcome, never a throw, never a faked image (the
/// Gateway #4 YARA-CLI absent posture).
///
/// Only LINUX AVML is embedded (x86-64 + aarch64, see the .csproj); on a macOS arm64 host it extracts
/// but cannot exec, degrading honestly. The WINDOWS acquirer (ForenRam, native/winram) is NEVER
/// embedded — it reaches the sidecar only when the operator provisions it themselves, so the absent
/// path above is the NORMAL expected state on Windows rather than an edge case.
///
/// The image is written ONLY to the operator's <c>--output</c>/external destination (LOCKED, §4),
/// never the target disk. The EXTRACTED ACQUIRER lands off-target too — the output working dir by
/// default, a RAM-backed tmpfs (/dev/shm) fallback if that media is noexec/FAT — and is purged in a
/// try/finally regardless of outcome, with its extraction path + method footprint-logged (§6.1).
/// </summary>
internal static class MemoryAcquirerRunner
{
    // Absolute path used only to chmod +x the extracted binary on Unix (arg-array, never a shell
    // string; H1 — absolute path, no PATH lookup).
    private static readonly string[] ChmodPaths = { "/bin/chmod", "/usr/bin/chmod" };
    private const string TmpfsFallback = "/dev/shm";

    // The default acquirer self-integrity check: the Ed25519-signed manifest (docs/gateways/licensing.md
    // §7 Q8). Injectable so tests can exercise the run/hash/purge path with a synthetic acquirer that
    // ISN'T in the shipped manifest; production always uses this default (the real avml pins).
    private static readonly Func<string, string, (bool Allowed, string Detail)> DefaultIntegrityVerifier =
        (name, sha256) => Licensing.AcquirerManifest.VerifyDigest(name, sha256);

    public static async Task<AcquireOutcome> AcquireAsync(
        string moduleId, AcquirerSpec spec, CollectionContext context, CancellationToken ct,
        Func<string, string, (bool Allowed, string Detail)>? integrityVerifier = null,
        CapacityDecision? forcedCapacity = null,
        long imageOverRamBytes = 0)
    {
        // Up-front elevation disclosure (§6 Q1 "elevation-gated + disclosed"): physical RAM capture
        // needs admin/root to load the driver/module and read physical memory. Reuse the same
        // privilege signal the scan-start log + manifest already use (Environment.IsPrivilegedProcess)
        // — no new probe. Stated before any work so a report reader sees the requirement, not just
        // the manifest's after-the-fact `elevated` field.
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"RAM capture needs administrator or root rights. {spec.Os} physical RAM capture requires elevation; this process is " +
            $"{(Environment.IsPrivilegedProcess ? "elevated" : "not elevated")}. Elevation ≠ installation; it is a " +
            "runtime requirement, disclosed here.");

        // (1) Resolve the vendored acquirer — embedded resource OR USB sidecar. Absent → disclosed skip.
        var (resourceStream, sidecarPath) = ResolveAcquirer(spec, context.SidecarBaseDirectory);
        if (resourceStream is null && sidecarPath is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"RAM capture was skipped because its capture tool is not on the media. {spec.Os} physical capture: the vendored acquirer for '{spec.Engine}' is not " +
                $"provisioned (neither embedded resource '{spec.EmbeddedResourceName}' nor USB sidecar " +
                $"'{spec.SidecarRelativePath}' is present). An absent acquirer is a normal shape, not a " +
                "failure. On Windows it is the normal expected state, but for a different reason than the other " +
                "platforms: the Windows acquirer is ForenSight's own driver (ForenRam, native/winram), not a " +
                "third-party binary — there is no vendor and no EULA — but it is a Windows kernel binary that " +
                "cannot be produced by the macOS/Linux .NET build, so it is not embedded as a resource. It must " +
                "be built on Windows and placed on the sidecar under 'acquirers/'. A separate provisioning step " +
                "is still required: whoever prepares the sidecar must hash the exact forenram_<arch>.exe they " +
                "built and record that digest into the signed acquirer manifest (Licensing.AcquirerManifest) " +
                "before the sidecar ships. The shipped manifest pins all four acquirer names, ForenRam included, so a " +
                "ForenRam whose digest is not the pinned one is refused at the self-integrity check and never " +
                "executed (fail-closed by design, not a defect). Linux AVML (MIT) is embedded " +
                "and pinned at build time, so it needs no provisioning. No image was produced; no kernel code " +
                "was loaded.");
            return new AcquireOutcome(spec.Os, spec.Mechanism, spec.Format, DriverOrModuleLoaded: false,
                Degraded: true, DegradedReason: "acquirer not provisioned (embedded resource + USB sidecar both absent)");
        }

        // (2) Mandatory pre-flight capacity check BEFORE any driver/module load (§6 Q5, LOCKED).
        var (ramBytes, ramSource) = RamCapacityCheck.ProbePhysicalRam();
        var freeBytes = forcedCapacity?.FreeBytes ?? RamCapacityCheck.AvailableFreeBytes(context.OutputDirectory);
        if (freeBytes < 0)
        {
            resourceStream?.Dispose();
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"RAM capture was refused because free space could not be checked. {spec.Os} physical capture: free space on the --output destination " +
                $"('{context.OutputDirectory}') could not be determined; refusing to start a multi-GB capture " +
                "that might fail mid-write (never start-and-fail). No kernel code was loaded.");
            return new AcquireOutcome(spec.Os, spec.Mechanism, spec.Format, false, true,
                "destination free space undeterminable — capture refused pre-flight.");
        }

        // Where the image actually lands (§4). ForenSight's designed deployment is a USB stick carried
        // by the examiner, so --output is normally external media and the image never touches the
        // seized disk. But the operator can legitimately point --output at the machine's own storage —
        // most obviously when someone runs the tool on their OWN system to test it — and in that case
        // a multi-GB write to the very volume being examined is a real event. So this is DISCLOSED,
        // not refused: refusing would break the self-test use case, and asserting "never the target
        // disk" unconditionally is the same false claim ArtifactTierRunner already had to retract.
        var sameVolume = OnSameVolume(context.OutputDirectory, context.TargetPath);
        context.Footprint.Record(FootprintKind.Other, moduleId, sameVolume switch
        {
            true => $"RAM capture will write to the volume being examined. The --output destination ('{context.OutputDirectory}') is on the same volume as " +
                    $"the scan target ('{context.TargetPath}'). A multi-GB memory image will be written to the volume " +
                    "under examination: that consumes unallocated space and will overwrite deleted-file evidence on " +
                    "it. This is correct and expected when testing ForenSight on the examiner's own machine. On a seized " +
                    "machine it is not — point --output at the ForenSight USB stick or other external media.",
            false => $"RAM: the --output destination ('{context.OutputDirectory}') is on a different volume from the " +
                     $"scan target ('{context.TargetPath}') — the image is written to external media, and the target " +
                     "volume is not written to.",
            null => $"RAM: could not determine whether the --output destination ('{context.OutputDirectory}') is on " +
                    $"the same volume as the scan target ('{context.TargetPath}'). Treat the image destination as " +
                    "possibly on-target; this is reported as unknown rather than assumed off-target.",
        });

        var capacity = forcedCapacity ?? RamCapacityCheck.Decide(ramBytes, freeBytes, spec.SupportsCompression, imageOverRamBytes);
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"RAM capture space check. RAM≈{Gib(ramBytes)} (size probe: {ramSource}), " +
            $"required≈{Gib(capacity.RequiredBytes)}, destination free={Gib(freeBytes)} → {capacity.Verdict}.");
        if (capacity.Verdict == CapacityVerdict.HardRefuse)
        {
            resourceStream?.Dispose();
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"RAM capture was refused because the output media is too small. {spec.Os} physical capture: even a compressed image (≈{Gib(capacity.CompressedEstimateBytes)}) " +
                $"exceeds the {Gib(freeBytes)} free on '{context.OutputDirectory}'. Free space or use larger external " +
                "media, then retry (never start-and-fail). No kernel code was loaded.");
            return new AcquireOutcome(spec.Os, spec.Mechanism, spec.Format, false, true,
                $"insufficient destination free space (need ≈{Gib(capacity.RequiredBytes)} raw / ≈{Gib(capacity.CompressedEstimateBytes)} compressed, have {Gib(freeBytes)})");
        }

        // (3) Extract → verify self-integrity (signed manifest) → chmod +x → run (acquirer writes the
        // file) → hash the persisted file (off Windows, or when ForenRam's in-stream digest is absent/mismatched) → validate → purge. Real on Linux/Windows hosts; on macOS
        // arm64 the extracted wrong-arch binary fails to exec and degrades honestly.
        return await ExtractRunPurgeAsync(moduleId, spec, context, resourceStream, sidecarPath, capacity,
            integrityVerifier ?? DefaultIntegrityVerifier, ct);
    }

    /// <summary>
    /// READ-ONLY attestation of the vendored acquirer, for the opt-out path (D2): resolve it exactly as
    /// <see cref="AcquireAsync"/> would, hash it, and run that digest through the real refuse-to-exec gate
    /// (<see cref="Licensing.AcquirerManifest.VerifyDigest"/>). Nothing is extracted, executed or loaded —
    /// so a bundle gate can prove the acquirer would actually run on-scene without a multi-GB capture.
    /// </summary>
    internal static async Task<string> ProbeAcquirerAsync(
        AcquirerSpec spec, string sidecarBaseDir, CancellationToken ct,
        Func<string, string, (bool Allowed, string Detail)>? integrityVerifier = null)
    {
        // Same name the manifest pins by and the runner extracts to — one source, no parallel derivation.
        var binaryName = Path.GetFileName(spec.SidecarRelativePath);
        var (embedded, sidecarPath) = ResolveAcquirer(spec, sidecarBaseDir);
        using (embedded)
        {
            if (embedded is null && sidecarPath is null)
                return $"RAM: acquirer probe — '{binaryName}' for {spec.Os} is absent: neither the embedded resource " +
                       $"'{spec.EmbeddedResourceName}' nor the sidecar path '{spec.SidecarRelativePath}' is present, so an " +
                       "on-scene --capture-ram run would be a disclosed skip and no memory image could be produced. " +
                       "Probe is READ-ONLY: nothing was extracted, executed or loaded, and nothing was written.";

            // Hash the SOURCE bytes: the runner hashes its extracted copy of these same bytes, and a probe
            // that wrote a copy first would put a file on disk for no gain.
            var sha256 = Convert.ToHexString(embedded is not null
                ? await System.Security.Cryptography.SHA256.HashDataAsync(embedded, ct)
                : await HashSidecarFileAsync(sidecarPath!, ct)).ToLowerInvariant();

            var (cleared, detail) = (integrityVerifier ?? DefaultIntegrityVerifier)(binaryName, sha256);
            var location = embedded is not null ? $"embedded resource '{spec.EmbeddedResourceName}'" : sidecarPath!;
            return $"RAM: acquirer probe — '{binaryName}' for {spec.Os} is present at {location}, sha256={sha256}, " +
                   $"signed-manifest verification {(cleared ? "PASSED" : "FAILED")}: {detail} " +
                   "Probe is READ-ONLY: nothing was extracted, executed or loaded, and nothing was written.";
        }
    }

    // Separate only because SHA256.HashDataAsync wants a Stream and the sidecar copy is a path.
    private static async Task<byte[]> HashSidecarFileAsync(string path, CancellationToken ct)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20,
            FileOptions.SequentialScan | FileOptions.Asynchronous);
        return await System.Security.Cryptography.SHA256.HashDataAsync(fs, ct);
    }

    private static (Stream? Embedded, string? SidecarPath) ResolveAcquirer(AcquirerSpec spec, string sidecarBaseDir)
    {
        var asm = Assembly.GetExecutingAssembly();
        var embedded = asm.GetManifestResourceStream(spec.EmbeddedResourceName);
        if (embedded is not null)
            return (embedded, null);

        var sidecar = Path.Combine(sidecarBaseDir, spec.SidecarRelativePath);
        if (File.Exists(sidecar))
            return (null, sidecar);

        return (null, null);
    }

    // The acquirer writes the image itself, so the only live signal is the file growing on the tool's own
    // media. No total is shown: the image runs to the highest physical address, not the installed RAM.
    private static async Task ReportImageGrowthAsync(string imagePath, CollectionContext context, CancellationToken stop)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var info = new FileInfo(imagePath);
                context.Progress.SetActivity(info.Exists && info.Length > 0
                    ? $"{Gib(info.Length)} written to the memory image"
                    : "Loading the memory driver");
                await Task.Delay(500, stop);
            }
        }
        catch (OperationCanceledException) { }
    }

    private static async Task<AcquireOutcome> ExtractRunPurgeAsync(
        string moduleId, AcquirerSpec spec, CollectionContext context,
        Stream? embedded, string? sidecarPath, CapacityDecision capacity,
        Func<string, string, (bool Allowed, string Detail)> integrityVerifier, CancellationToken ct)
    {
        var degradedNote = capacity.Verdict == CapacityVerdict.OkCompressed
            ? " (compression AUTO-ENABLED — raw did not fit; the hash covers the compressed artifact)"
            : "";

        // Extract to the off-target output working dir; RAM-backed tmpfs fallback on Unix if that
        // media rejects exec (noexec/FAT) — NEVER the target's persistent disk (§6.1, LOCKED).
        var (workDir, usedTmpfs) = ChooseWorkDir(context.OutputDirectory);
        Directory.CreateDirectory(workDir);
        var binaryName = Path.GetFileName(spec.SidecarRelativePath);
        var extractedBinary = Path.Combine(workDir, binaryName);
        // Hoisted so the finally can purge a PARTIAL image on the failure path (§4/§6 — a failed
        // capture, e.g. an HVCI/VBS driver block, must leave NOTHING under --output, never a
        // partial/zero-byte image). RunAndHashAsync opens this FileMode.Create before it can know
        // the exit code, so bytes land before a non-zero exit throws.
        var imagePath = Path.Combine(context.OutputDirectory, spec.ImageFileName);
        var captureSucceeded = false;
        // Finding #7-1 state: the registered-driver census taken just before the acquirer ran, so the
        // finally can tell what the acquirer LEFT BEHIND from what was already there.
        IReadOnlySet<string>? driverServicesBefore = null;
        // Records that the acquirer PROCESS ACTUALLY STARTED — not merely that we tried (B5).
        var acquirerProcessStarted = false;

        try
        {
            using (var dst = new FileStream(extractedBinary, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                if (embedded is not null)
                    await embedded.CopyToAsync(dst, ct);
                else
                    using (var src = new FileStream(sidecarPath!, FileMode.Open, FileAccess.Read))
                        await src.CopyToAsync(dst, ct);
            }

            // M1 RESOLVED (§15 self-integrity, docs/gateways/licensing.md §7 Q8): compute the extracted
            // acquirer's own SHA-256 and ENFORCE it against the Ed25519-signed acquirer manifest BEFORE
            // any chmod/exec. A swapped/tampered resource fails the pinned-digest check and is REFUSED
            // (degrade, never run) — not merely logged. Same Ed25519 verify path as the licence.
            var acquirerHash = await ImageHasher.HashFileAsync(extractedBinary, ct);
            var (cleared, verifyDetail) = integrityVerifier(binaryName, acquirerHash.Sha256Hex);
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"RAM: extracted the '{spec.Engine}' acquirer '{binaryName}' sha256={acquirerHash.Sha256Hex} to " +
                $"'{extractedBinary}' ({(usedTmpfs ? "RAM-backed tmpfs fallback — output media rejected exec" : "off-target output working dir")}, " +
                $" — never the target's persistent disk; purged after the run. Manifest check: {verifyDetail}");
            if (!cleared)
            {
                // Tamper/mismatch — refuse to exec the swapped binary. Plain degraded outcome (NOT the
                // minidump consolation): a self-integrity refusal must read unmistakably as a refusal.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"RAM capture was refused because the capture tool failed its integrity check. {spec.Os} physical capture: {verifyDetail} The acquirer was not executed " +
                    "since its self-integrity check did not pass.");
                return new AcquireOutcome(spec.Os, spec.Mechanism, spec.Format, DriverOrModuleLoaded: false,
                    Degraded: true, DegradedReason: $"acquirer self-integrity refusal — {verifyDetail}");
            }

            if (!OperatingSystem.IsWindows())
                await ChmodExecAsync(moduleId, extractedBinary, context, ct);

            if (spec.LoadsKernelCode)
                context.Footprint.Record(FootprintKind.Elevation, moduleId,
                    $"RAM: {spec.Os} physical capture loads kernel code — the '{spec.Engine}' acquirer's own " +
                    "signed driver/module is loaded to read physical memory. This is an affirmative kernel-state " +
                    "change on the target (service/module registration + load/unload). Disclosed openly — this is " +
                    "the one module that cannot be zero-Scan Activity Log on the target.");

            // The acquirer WRITES THE IMAGE FILE ITSELF to the off-target destination (AVML/DumpIt
            // are file-output tools, not stdout streamers) — we then hash the persisted file (§6 Q4,
            // resolves deferral-D), unless ForenRam reports an in-stream digest covering the file's exact length.
            // CWD is pinned to workDir so any relative-path write also stays off-target.
            var compress = capacity.Verdict == CapacityVerdict.OkCompressed;
            // Census FIRST so the finally can attribute any newly-registered driver service (#7-1).
            if (NeedsDriverServiceCleanup(spec))
                driverServicesBefore = await DriverServiceNamesAsync(moduleId, context, ct);
            acquirerProcessStarted = true;
            int exit;
            string stderr;
            string stdout;
            using var pollStop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var poll = ReportImageGrowthAsync(imagePath, context, pollStop.Token);
            try
            {
                (exit, stderr, stdout) = await RunAcquirerAsync(moduleId, spec, extractedBinary, workDir, imagePath, compress, context, ct);
            }
            // CreateProcess itself refused (WDAC/AppLocker block, ERROR_ELEVATION_REQUIRED, non-PE or
            // wrong-arch sidecar): no process ever existed, so there is nothing for cleanup to attribute.
            catch (System.ComponentModel.Win32Exception)
            {
                acquirerProcessStarted = false;
                throw;
            }
            finally
            {
                pollStop.Cancel();
                await poll;
            }

            // A degraded capture is NOT a failure: the image exists and is worth keeping, it simply
            // contains zero-filled regions the hardware would not surrender. It must never be labelled
            // clean, though, so it is carried through to Degraded=true rather than into `failure`.
            var partialRead = exit == AcquirerDegradedExitCode;
            var unloadIncomplete = exit == AcquirerUnloadIncompleteExitCode;
            if (partialRead || unloadIncomplete)
                exit = 0;

            string? failure =
                exit != 0 ? $"acquirer exited {exit}{StderrSnippet(stderr)}"
                : !File.Exists(imagePath) ? "acquirer exited 0 but wrote no image file"
                : null;

            if (failure is null)
            {
                var imageBytes = new FileInfo(imagePath).Length;
                // ForenRam hashes in-stream (DumpIt/WinPmem method); its digest is used only if it covers exactly the file's length.
                var (inStream, fallbackReason) = InStreamHash(spec.Os, stdout, imageBytes);
                // ponytail: tuning instrumentation (read/write/hash split the operator asked for); drop once capture speed is settled.
                var throughput = AcquirerThroughput(stdout);
                if (throughput is not null)
                    context.Footprint.Record(FootprintKind.Other, moduleId, $"RAM: acquirer timing (read vs write vs hash) — {throughput}");
                var hashedInStream = inStream is not null;
                var hash = inStream ?? await ImageHasher.HashFileAsync(imagePath, ct, done =>
                    context.Progress.SetActivity($"{Gib(done)} hashed of {Gib(imageBytes)} (SHA-256 + MD5)"));
                // Zero-byte safety net (§4/§6 "never a fake/zero-byte image"): exit 0 but an empty
                // image (e.g. a mis-wired output arg) must NOT be a success. ponytail: hard 0-byte
                // floor only — a GB-scale plausibility floor needs the real binary's minimum-size
                // behaviour, §17 provisioning round.
                if (hash.ByteCount == 0)
                    failure = "acquirer exited 0 but produced a 0-byte image (empty capture)";
                else
                {
                    await ImageHasher.WriteSidecarsAsync(imagePath, hash, ct);
                    context.Footprint.Record(FootprintKind.Other, moduleId, hashedInStream
                        ? $"RAM: {spec.Os} physical image written by the acquirer to '{imagePath}' ({Gib(hash.ByteCount)}, {spec.Format}{degradedNote}) " +
                          $"— hashed IN-STREAM by the acquirer: SHA-256 and MD5 were computed over the exact " +
                          "bytes it wrote at each image offset, in file order, with the holes between physical ranges (and any zero-filled " +
                          "unreadable chunk) hashed as the zeros the file holds there. The file's length was verified equal to the hashed " +
                          $"length ({hash.ByteCount} bytes) by the acquirer and again by ForenSight. The image was not re-read from disk to " +
                          $"produce these digests: sha256={hash.Sha256Hex}, md5={hash.Md5Hex}. Re-verify offline over the image file with " +
                          "`shasum -a 256` / `md5sum`, `certutil -hashfile <image> SHA256`, or `Get-FileHash`. External destination only."
                        : $"RAM: {spec.Os} physical image written by the acquirer to '{imagePath}' ({Gib(hash.ByteCount)}, {spec.Format}{degradedNote}) " +
                          $"— hashed over the persisted file: sha256={hash.Sha256Hex}, md5={hash.Md5Hex}. External destination only." +
                          (fallbackReason is null ? "" : $" The whole image was re-read to hash it since {fallbackReason}."));
                    captureSucceeded = true; // only now is the image a keeper — any failure above purges it

                    // The acquirer told us part of RAM was unreadable and zero-filled, or that it could
                    // not fully deregister itself. Both reach the manifest; neither is allowed to read
                    // as a clean capture just because an image exists and hashes.
                    string? degradedReason = null;
                    if (partialRead)
                        degradedReason = "capture incomplete — regions of physical memory were unreadable and are " +
                                         "ZERO-FILLED in the image. The zeros are not evidence of empty memory. " +
                                         AcquirerDetail(stderr, stdout);
                    else if (unloadIncomplete)
                        degradedReason = "image is complete, but the acquirer could not fully deregister its kernel " +
                                         "service and/or delete its unpacked driver. " + AcquirerDetail(stderr, stdout);

                    if (degradedReason is not null)
                        context.Footprint.Record(FootprintKind.Other, moduleId,
                            $"RAM: {spec.Os} capture degraded — {degradedReason}");

                    return new AcquireOutcome(spec.Os, spec.Mechanism, spec.Format, spec.LoadsKernelCode,
                        Degraded: degradedReason is not null, DegradedReason: degradedReason,
                        DestinationPath: imagePath, ByteCount: hash.ByteCount, Sha256: hash.Sha256Hex, Md5: hash.Md5Hex);
                }
            }

            // Full physical capture failed — degrade (Windows: try the §8.3 minidump consolation).
            return await FailureOutcomeAsync(moduleId, spec, context, failure, ct);
        }
        // Any non-cancellation failure degrades to a manifest fact (finally still purges) — a
        // facts-only reader must always see a manifest, never lose it to an unlisted exception type.
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return await FailureOutcomeAsync(moduleId, spec, context,
                $"acquirer could not be extracted/run ({ex.GetType().Name}: {ex.Message})", ct);
        }
        finally
        {
            // Finding #7-1: a driver service the acquirer registered must never outlive the run. The
            // whole cleanup is caught (B1) — it runs inside the finally, so ANY throw escaping it would
            // abandon the purge below, strand a partial multi-GB image on the evidence media that the
            // footprint promises was purged, drop the RAM manifest fact from the report, and mask an
            // in-flight cancellation as a crash. A cleanup failure is DISCLOSED, never thrown.
            var driverServiceMayRemain = false;
            if (NeedsDriverServiceCleanup(spec) && acquirerProcessStarted)
            {
                try
                {
                    driverServiceMayRemain = await CleanUpDriverServiceAsync(moduleId, context, driverServicesBefore, workDir);
                }
                catch (Exception ex)
                {
                    driverServiceMayRemain = true;
                    context.Footprint.Record(FootprintKind.Elevation, moduleId,
                        $"RAM: Windows driver-service cleanup itself failed ({ex.GetType().Name}: {ex.Message}) — the " +
                        "stop/delete pass did not complete. If the acquirer registered A KERNEL-DRIVER service, it " +
                        "MAY STILL BE REGISTERED on this machine. Verify manually with `sc query type= driver " +
                        "state= all` and remove any acquirer service with `sc stop <name>` + `sc delete <name>`. " +
                        "Disclosed rather than swallowed; the rest of the purge continued.");
                }
            }
            embedded?.Dispose(); // dispose the embedded-resource stream even if an early copy threw
            // H3: purging the work dir out from under a service that is STILL REGISTERED against an
            // image inside it would MANUFACTURE the exact phantom-service defect #7-1 exists to
            // prevent. So when removal could not be confirmed, the extracted binary + work dir are
            // deliberately RETAINED and that retention is disclosed — never a silent claim of purge.
            if (driverServiceMayRemain)
            {
                context.Footprint.Record(FootprintKind.Elevation, moduleId,
                    $"RAM: the extracted acquirer '{extractedBinary}' and its work dir '{workDir}' were retained on " +
                    "purpose, not purged: a kernel-driver service attributed to that directory could not be " +
                    "confirmed removed, and deleting the directory would leave a phantom service pointing at a " +
                    "missing image — the very defect this cleanup exists to prevent. Remove the service first " +
                    "(`sc delete <name>`), then delete this directory manually. Both paths are off-target (the " +
                    "operator's --output media), never the target's persistent disk.");
            }
            else
            {
                // Purge the extracted binary regardless of outcome (§6.1 try/finally).
                TryDelete(extractedBinary);
                if (!TryDeleteDir(workDir))
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"RAM: the acquirer work dir '{workDir}' could not be deleted (it is still in use, or " +
                        "permissions denied it). It is off-target (under the operator's --output media, never the " +
                        "target's persistent disk) but it did survive the run — disclosed here rather than " +
                        "reported as purged. Delete it manually.");
            }
            // On any failure/degradation, purge the PARTIAL image + its (possibly orphaned) .sha256
            // sidecar so a failed capture leaves NOTHING under --output (§4/§6). A successful capture
            // keeps both.
            if (!captureSucceeded)
            {
                TryDelete(imagePath);
                TryDelete(imagePath + ".sha256");
                TryDelete(imagePath + ".md5");
            }
        }
    }

    /// <summary>Runs the acquirer arg-array (§0.2) with the off-target image path as its OUTPUT arg —
    /// AVML/DumpIt write the file THEMSELVES (they are file-output tools, not stdout streamers, so
    /// deferral-D's stdout ambiguity is gone). Via <see cref="ProcessRunner"/> for its arg-array +
    /// footprint + kill hardening, with CWD pinned to the off-target work dir; no timeout (a real
    /// multi-GB capture legitimately takes minutes). Returns exit code, stderr and stdout (which carries
    /// ForenRam's in-stream digest and timing lines); otherwise the caller hashes the persisted file.</summary>
    private static async Task<(int Exit, string StdErr, string StdOut)> RunAcquirerAsync(
        string moduleId, AcquirerSpec spec, string binaryPath, string workDir, string imagePath, bool compress, CollectionContext context, CancellationToken ct)
    {
        var args = spec.BuildArgs(imagePath, compress);
        // stdout is KEPT. ForenRam reports unreadable, zero-filled regions on its progress stream, and
        // discarding it meant a capture with fabricated zeros still produced degraded=false and a
        // hash — an examiner certifying manufactured content. See AcquirerDegradedExitCode.
        var (exit, stdout, stderr) = await ProcessRunner.RunAsync(
            binaryPath, args, moduleId, "RAM Acquire", context.Footprint, ct, timeout: null, workingDirectory: workDir);
        return (exit, stderr, stdout);
    }

    /// <summary>
    /// Whether <paramref name="a"/> and <paramref name="b"/> sit on the same mounted volume.
    /// null means undeterminable — which is disclosed as uncertainty, never assumed to be "off-target".
    /// </summary>
    private static bool? OnSameVolume(string a, string b)
    {
        try
        {
            var ra = VolumeRootOf(a);
            var rb = VolumeRootOf(b);
            if (ra.Length == 0 || rb.Length == 0) return null;
            return string.Equals(ra, rb,
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        }
        catch { return null; }
    }

    private static string VolumeRootOf(string path)
    {
        var full = Path.GetFullPath(path);
        if (OperatingSystem.IsWindows())
            return Path.GetPathRoot(full) ?? string.Empty;

        // Unix: the longest mount point that prefixes this path is the volume holding it.
        var best = string.Empty;
        foreach (var d in DriveInfo.GetDrives())
        {
            var mount = d.RootDirectory.FullName;
            if (full.StartsWith(mount, StringComparison.Ordinal) && mount.Length > best.Length)
                best = mount;
        }
        return best;
    }

    private static readonly System.Text.RegularExpressions.Regex ForenRamHashLine = new(
        @"^forenram: hash sha256=([0-9a-f]{64}) md5=([0-9a-f]{32}) bytes=(\d{1,19})\r?$",
        System.Text.RegularExpressions.RegexOptions.Multiline | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>ForenRam's in-stream digest when it covers exactly <paramref name="fileLength"/> bytes; otherwise null plus why
    /// the file must be re-read (reason is null off Windows, where re-reading is simply the method).</summary>
    internal static (ImageHashResult? Hash, string? FallbackReason) InStreamHash(HostOs os, string stdout, long fileLength)
    {
        if (os != HostOs.Windows) return (null, null);
        // Exactly one well-formed line; absent, malformed or repeated (ambiguous) all fall back.
        var m = ForenRamHashLine.Matches(stdout);
        if (m.Count != 1 || !long.TryParse(m[0].Groups[3].Value, out var bytes) || bytes <= 0)
            return (null, "the acquirer reported no in-stream digest");
        return bytes == fileLength
            ? (new ImageHashResult(bytes, m[0].Groups[1].Value, m[0].Groups[2].Value), null)
            : (null, $"the acquirer's in-stream digest covers {bytes} bytes but the file is {fileLength} bytes");
    }

    /// <summary>The acquirer's own throughput lines ("forenram: wrote …", "forenram: timing …"), bounded, or null.</summary>
    internal static string? AcquirerThroughput(string stdout)
    {
        var lines = stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(l => l.StartsWith("forenram: wrote ", StringComparison.Ordinal) || l.StartsWith("forenram: timing ", StringComparison.Ordinal))
            .Take(2)
            .Select(l => l.Length > 400 ? l[..400] + "…" : l)
            .ToList();
        return lines.Count == 0 ? null : string.Join(" | ", lines);
    }

    /// <summary>ForenRam's "capture completed but part of RAM was unreadable and is zero-filled in the
    /// image" exit code. The image is still worth keeping — it just may never be labelled clean.</summary>
    internal const int AcquirerDegradedExitCode = 3;

    /// <summary>ForenRam's "capture is fine but the driver service or unpacked .sys may still be on the
    /// target" exit code. Residue, not evidence loss — the census cleanup below is the actual backstop.</summary>
    internal const int AcquirerUnloadIncompleteExitCode = 4;

    /// <summary>The acquirer's own words, for a degraded outcome. stderr carries the machine-readable
    /// reason; stdout the progress detail. Both are bounded so a chatty acquirer cannot flood a fact.</summary>
    private static string AcquirerDetail(string stderr, string stdout)
    {
        var detail = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
        detail = string.Join(" ", detail.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                                        .Where(l => l.Contains("DEGRADED", StringComparison.Ordinal) ||
                                                    l.Contains("INCOMPLETE", StringComparison.Ordinal))
                                        .Take(4));
        if (string.IsNullOrWhiteSpace(detail)) return "The acquirer reported no further detail.";
        return detail.Length > 600 ? detail[..600] + "…" : detail;
    }

    // ---- Finding #7-1: the acquirer's driver service must not outlive the run --------------------
    //
    // WinPmem left a phantom `winpmem` SCM service pointing at an already-deleted .sys after every
    // failed capture — a permanent, undisclosed modification to a seized machine. DumpIt 3.6.20230117
    // does NOT: MEASURED on a real host (Windows 11 ARM64 build 10.0.26200, 2026-08-18) at 312 driver
    // services before the capture and 312 after, with nothing left in %TEMP%, beside the exe, or in
    // System32\drivers — so this cleanup correctly takes its "nothing appeared" branch. It stays as
    // the safety net for the other DumpIt builds/versions, which remain unmeasured. The service name
    // is still DISCOVERED (a before/after census), never guessed from a hardcoded string; DumpIt's
    // /D (DRIVERNAME) could name it deterministically and is the upgrade path if a future build ever
    // does leave one behind.

    /// <summary>Runtime-gated (never build-time): a clean no-op off Windows and for any acquirer that
    /// loads no kernel code.</summary>
    private static bool NeedsDriverServiceCleanup(AcquirerSpec spec) =>
        spec.Os == HostOs.Windows && spec.LoadsKernelCode && OperatingSystem.IsWindows();

    // Absolute path, resolved not hardcoded (no "C:\Windows\..."), so no PATH lookup can be hijacked.
    private static string ScExePath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "sc.exe");

    /// <summary>Names of every registered kernel-driver service, or null if the census could not be
    /// taken (commonly: not elevated). Null is propagated so the footprint says "cannot confirm"
    /// rather than asserting a clean unload it never verified.</summary>
    private static async Task<IReadOnlySet<string>?> DriverServiceNamesAsync(
        string moduleId, CollectionContext context, CancellationToken ct)
    {
        try
        {
            // bufsize= raises sc.exe's enumeration buffer well past the default, which otherwise
            // TRUNCATES a full driver list — a truncated census is a wrong census (B4).
            var (exit, stdout, _) = await ProcessRunner.RunAsync(
                ScExePath(), new[] { "query", "type=", "driver", "state=", "all", "bufsize=", "262144" },
                moduleId, "RAM driver-service census", context.Footprint, ct, TimeSpan.FromSeconds(60));
            if (exit != 0)
                return null;
            return ParseDriverServiceNames(stdout);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    // No Windows install has anything like this few registered driver services (a bare Server Core
    // install has well over a hundred). A parse that yields fewer therefore did not read the census —
    // locale/format drift in the SERVICE_NAME: label, or a truncated buffer — and must degrade to
    // "could not confirm", never to the reassuring "nothing was left behind" branch (B4: the
    // CLAUDE.md broken-vs-legitimately-empty trap, where both look identical).
    private const int MinPlausibleDriverServiceCount = 10;

    /// <summary>Pure `sc query type= driver` parser. Returns null — could-not-confirm — for output
    /// that parses to an IMPLAUSIBLY small set, so a broken parse fails to the honest branch.</summary>
    internal static IReadOnlySet<string>? ParseDriverServiceNames(string stdout)
    {
        var names = stdout.Split('\n')
            .Select(l => l.Trim())
            .Where(l => l.StartsWith("SERVICE_NAME:", StringComparison.OrdinalIgnoreCase))
            .Select(l => l["SERVICE_NAME:".Length..].Trim())
            .Where(n => n.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        return names.Count < MinPlausibleDriverServiceCount ? null : names;
    }

    // Overall budget for the whole cleanup pass. Cleanup must NOT observe the scan's cancellation
    // token (it has to run after a cancelled capture), but uncancellable must not mean unbounded —
    // sc stop on a driver with outstanding IRPs can hang per service (H2).
    private static readonly TimeSpan CleanupBudget = TimeSpan.FromMinutes(3);

    /// <summary>Re-census after the run, then stop + delete any driver service that appeared during it
    /// AND is attributable to the acquirer. Discloses load, unload and removal — or, when it cannot
    /// confirm, says exactly that instead of claiming a clean machine. Returns true when a service
    /// attributed to our work dir MAY STILL BE REGISTERED, so the caller must not delete that
    /// directory out from under it.</summary>
    private static async Task<bool> CleanUpDriverServiceAsync(
        string moduleId, CollectionContext context, IReadOnlySet<string>? before, string workDir)
    {
        // Own token, never the scan's: cleanup must still run after a cancelled/failed capture, but
        // under its own hard time budget rather than unbounded (H2).
        using var budget = new CancellationTokenSource(CleanupBudget);
        var ct = budget.Token;
        var after = before is null ? null : await DriverServiceNamesAsync(moduleId, context, ct);
        if (before is null || after is null)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "RAM: Windows driver-service cleanup could not be confirmed — the registered-driver census " +
                "(sc.exe query type= driver state= all) did not complete, commonly since this process is not " +
                "elevated. If the acquirer registered a kernel-driver service, it may still be registered on " +
                "this machine. Verify manually with `sc query type= driver state= all` and remove any acquirer " +
                "service with `sc stop <name>` + `sc delete <name>`. Recorded as unverified.");
            return false;
        }

        var appeared = after.Except(before, StringComparer.OrdinalIgnoreCase).ToList();
        if (appeared.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "RAM: Windows driver-service cleanup — no kernel-driver service that was absent before the run " +
                "is registered after it, so the acquirer left no SCM service behind and nothing needed removing. " +
                "This does not prove no kernel driver was loaded during the run (the acquirer may load and " +
                "unload cleanly); it proves only that none remained registered afterwards.");
            return false;
        }

        var mayRemain = false;
        foreach (var name in appeared)
        {
            var image = await ServiceImagePathAsync(moduleId, name, context, ct);
            // THE ONLY PROVABLE ATTRIBUTION: the service's ImagePath resolves inside OUR OWN extraction
            // work dir. There is deliberately no second arm here. A "the image file no longer exists"
            // arm was removed as a forensic catastrophe: File.Exists is false for ACL-denied paths,
            // images on locked/disconnected volumes, every un-normalised ImagePath form, and truncated
            // sc output — and it is ADVERSARIALLY REACHABLE, since malware on the live target can
            // register a driver service with a nonexistent image path during the acquisition window and
            // have ForenSight delete it, turning an evidence tool into a remotely-triggerable
            // anti-forensic weapon running on the examiner's credentials. Normalisation that fails now
            // fails CLOSED (unattributable → left alone), never open.
            var attributable = IsAcquirerWorkDirImage(image, workDir);
            if (!attributable)
            {
                context.Footprint.Record(FootprintKind.Elevation, moduleId,
                    $"RAM: kernel-driver service '{name}' (ImagePath as reported by sc: {image ?? "unreadable"}) " +
                    "became registered during the acquisition window but is not attributable to the acquirer — its " +
                    "image does not resolve inside ForenSight's own extraction work dir, which is the only " +
                    "attribution that can be proven. It was left untouched: deleting a driver service off a seized " +
                    "machine on anything weaker than proof would be a far worse forensic outcome than leaving one " +
                    "behind with a Scan Activity Log entry naming it. Recorded here so the examiner can account for it. " +
                    "Note that ForenSight's extraction work dir is purged after this, so if this service should " +
                    "later prove to be the acquirer's after all, its ImagePath as quoted above is the record of " +
                    "where its image stood.");
                continue;
            }

            // H2: the disclosure is written BEFORE the modification, so a hard kill mid-pass can never
            // leave the target changed with no footprint entry describing the change.
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"RAM: the acquirer registered kernel-driver service '{name}' (image: {image}) on this target — an " +
                "affirmative kernel-state change, attributed to ForenSight since its image lies inside " +
                $"ForenSight's own extraction work dir '{workDir}'. ForenSight is now about to unload it " +
                "(`sc stop`) and deregister it (`sc delete`). The outcome of both is recorded in the entry that " +
                "follows this one; if no such entry exists, cleanup was interrupted after this point and the " +
                "service state on this machine is UNKNOWN — verify with `sc query " + name + "`.");

            try
            {
                var (stopExit, _, stopErr) = await ProcessRunner.RunAsync(
                    ScExePath(), new[] { "stop", name }, moduleId, "RAM driver-service unload", context.Footprint, ct, TimeSpan.FromSeconds(60));
                var (delExit, _, delErr) = await ProcessRunner.RunAsync(
                    ScExePath(), new[] { "delete", name }, moduleId, "RAM driver-service removal", context.Footprint, ct, TimeSpan.FromSeconds(60));
                // `sc delete` exit 0 only MARKS the service for deletion — the registry key survives
                // until the last handle closes and the driver unloads, so a failed stop can leave it
                // registered despite a zero exit. Removal is therefore VERIFIED, never asserted (B3).
                var (queryExit, _, _) = await ProcessRunner.RunAsync(
                    ScExePath(), new[] { "query", name }, moduleId, "RAM driver-service removal check", context.Footprint, ct, TimeSpan.FromSeconds(30));
                var confirmedGone = queryExit == ErrorServiceDoesNotExist;
                mayRemain |= !confirmedGone;
                context.Footprint.Record(FootprintKind.Elevation, moduleId,
                    $"RAM: driver-service removal outcome for '{name}' — `sc stop` exit {stopExit}" +
                    (stopExit == 0 ? "" : $" (NON-ZERO{StderrSnippet(stopErr)}: this may mean already stopped, but it " +
                                          "equally covers access denied and a driver that refused to unload — ForenSight does not " +
                                          "claim to know which)") +
                    $"; `sc delete` exit {delExit}{(delExit == 0 ? "" : StderrSnippet(delErr))}; post-delete " +
                    $"`sc query {name}` exit {queryExit}. " +
                    (confirmedGone
                        ? $"VERIFIED REMOVED — `sc query {name}` reports the service does not exist ({ErrorServiceDoesNotExist} " +
                          "ERROR_SERVICE_DOES_NOT_EXIST), so no phantom service is left behind."
                        : $"REMOVAL NOT CONFIRMED — `sc query {name}` did not report ERROR_SERVICE_DOES_NOT_EXIST, so THE " +
                          "SERVICE MAY STILL BE REGISTERED on this machine (`sc delete` only marks a service for deletion; " +
                          "the key survives until the last handle closes and the driver unloads). Verify and remove manually " +
                          $"with `sc query {name}` / `sc delete {name}`."));
            }
            catch (Exception ex)
            {
                // One service's failure must not skip the others, and must not escape into the finally.
                mayRemain = true;
                context.Footprint.Record(FootprintKind.Elevation, moduleId,
                    $"RAM: driver-service removal for '{name}' did not complete ({ex.GetType().Name}: {ex.Message}) — " +
                    "the stop/delete/verify sequence was interrupted (commonly the cleanup time budget, or a driver " +
                    "with outstanding IRPs refusing to unload). The service may still be registered; verify with " +
                    $"`sc query {name}` and remove manually with `sc delete {name}`.");
            }
        }

        return mayRemain;
    }

    // ERROR_SERVICE_DOES_NOT_EXIST — sc.exe's exit code when the named service is genuinely gone. Any
    // other exit (0 = still there, 5 = access denied, …) is NOT proof of removal.
    private const int ErrorServiceDoesNotExist = 1060;

    /// <summary>The raw BINARY_PATH_NAME value `sc qc` reports for one service, verbatim and
    /// un-normalised (so the footprint can quote exactly what SCM said), or null if unreadable.</summary>
    private static async Task<string?> ServiceImagePathAsync(
        string moduleId, string serviceName, CollectionContext context, CancellationToken ct)
    {
        try
        {
            // sc qc takes its buffer size POSITIONALLY (unlike sc query's `bufsize=`); without it the
            // reported ImagePath can be TRUNCATED, and a truncated path must never drive attribution.
            var (exit, stdout, _) = await ProcessRunner.RunAsync(
                ScExePath(), new[] { "qc", serviceName, "8192" }, moduleId, "RAM driver-service query", context.Footprint, ct, TimeSpan.FromSeconds(30));
            if (exit != 0)
                return null;
            var line = stdout.Split('\n').FirstOrDefault(l => l.TrimStart().StartsWith("BINARY_PATH_NAME", StringComparison.OrdinalIgnoreCase));
            var raw = line?[(line.IndexOf(':') + 1)..].Trim();
            return string.IsNullOrEmpty(raw) ? null : raw;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    /// <summary>
    /// The one attribution predicate (B2): does this service's ImagePath resolve to a file inside
    /// ForenSight's own extraction work dir? Pure and OS-independent so it is testable off Windows.
    /// Every un-resolvable form answers FALSE — unattributable, disclosed, left untouched.
    /// </summary>
    internal static bool IsAcquirerWorkDirImage(string? binaryPathName, string workDir)
    {
        var image = NormalizeServiceImagePath(binaryPathName);
        if (image is null || string.IsNullOrWhiteSpace(workDir))
            return false;
        var root = FullPathOrNull(workDir);
        if (root is null)
            return false;
        // Path PREFIX, never a raw substring: "…/case1x" must not match work dir "…/case1".
        return image.Equals(root, StringComparison.OrdinalIgnoreCase)
            || image.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// `sc qc` BINARY_PATH_NAME → one plain rooted filesystem path, or null when the form cannot be
    /// resolved to one PROVABLY. Handles the quoted-path-with-arguments form (`"C:\x.sys" -k svc`),
    /// %SystemRoot%-style environment forms, the `\??\` and `\SystemRoot\` NT-namespace prefixes, and
    /// the Windows-dir-relative bare form. Returns null — never a guess — for `\Device\HarddiskVolumeN\`,
    /// `\??\UNC\` and plain UNC paths, which name no DOS path this process can resolve. Failing to
    /// normalise must fail CLOSED, because null now means "left untouched" rather than "delete it".
    /// </summary>
    internal static string? NormalizeServiceImagePath(string? binaryPathName)
    {
        var raw = binaryPathName?.Trim();
        if (string.IsNullOrEmpty(raw))
            return null;

        // `"C:\path with spaces\x.sys" -k args` — the image is what sits inside the first quote pair.
        if (raw[0] == '"')
        {
            var close = raw.IndexOf('"', 1);
            if (close < 0)
                return null;
            raw = raw[1..close].Trim();
            if (raw.Length == 0)
                return null;
        }

        // %SystemRoot%\… — expand; a variable that does not resolve leaves the path unprovable.
        if (raw.Contains('%'))
        {
            raw = Environment.ExpandEnvironmentVariables(raw);
            if (raw.Contains('%'))
                return null;
        }

        // NT-namespace + network forms that name no resolvable DOS path.
        if (raw.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase)
            || raw.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
            || raw.StartsWith(@"\\", StringComparison.Ordinal))
            return null;

        if (raw.StartsWith(@"\??\", StringComparison.Ordinal))
            raw = raw[4..];
        else if (raw.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            raw = Path.Combine(WindowsDirectory(), raw[@"\SystemRoot\".Length..]);

        if (string.IsNullOrWhiteSpace(raw))
            return null;
        // A bare relative ImagePath is Windows-directory-relative, per SCM semantics.
        if (!Path.IsPathRooted(raw))
            raw = Path.Combine(WindowsDirectory(), raw);

        return FullPathOrNull(raw);
    }

    private static string WindowsDirectory() => Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    // Path.GetFullPath collapses ./.. and unifies separators; a path it rejects is unprovable, not ours.
    private static string? FullPathOrNull(string path)
    {
        try { return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or IOException or System.Security.SecurityException)
        {
            return null;
        }
    }

    /// <summary>Degrade path for a failed full physical capture. On Windows (runtime-gated) it tries
    /// the §8.3 process-minidump consolation; everywhere else it is an honest degraded manifest.
    /// Never a full-capture-looking success.</summary>
    private static async Task<AcquireOutcome> FailureOutcomeAsync(
        string moduleId, AcquirerSpec spec, CollectionContext context, string why, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"RAM: {spec.Os} full physical capture degraded — {why}. No usable full RAM image was produced.");

        // Windows §8.3 minidump fallback — runtime-gated so non-Windows never enters the P/Invoke.
        if (spec.Os == HostOs.Windows && OperatingSystem.IsWindows())
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "RAM: falling back to a selective-process MINIDUMP (partial — process memory only, " +
                "not a full physical RAM image). This is a labeled degraded consolation, never the deliverable.");
            var dumps = await Windows.WindowsMinidumpFallback.CaptureAsync(moduleId, context, ct);
            return BuildMinidumpOutcome(why, dumps);
        }

        // Attribute an unprivileged failure to likely-missing-elevation (honest "likely", not certain).
        var reason = Environment.IsPrivilegedProcess
            ? $"acquirer run failed: {why}"
            : $"acquirer run failed: {why} — probably missing elevation (physical RAM capture requires admin/root; this process is not elevated)";
        // DriverOrModuleLoaded=false: a FAILED capture confirms no successful driver/module load. The
        // up-front "loads KERNEL CODE" footprint line already discloses the ATTEMPT (§4); this boolean
        // never over-claims a kernel modification we couldn't confirm.
        return new AcquireOutcome(spec.Os, spec.Mechanism, spec.Format, DriverOrModuleLoaded: false, Degraded: true, DegradedReason: reason);
    }

    /// <summary>Pure labeling for the Windows §8.3 minidump consolation (testable without the
    /// P/Invoke): mechanism + degraded_reason make it UNMISTAKABLE this is not a full RAM image, and
    /// the per-process dumps ride in <see cref="AcquireOutcome.PartialDumps"/>. No full-image
    /// filename/hash/byte_count — a partial minidump is many files, not one image.</summary>
    public static AcquireOutcome BuildMinidumpOutcome(string whyFullFailed, IReadOnlyList<string> dumps) =>
        new(HostOs.Windows,
            Mechanism: "Windows process minidump (partial — not full physical RAM)",
            Format: "dmp",
            DriverOrModuleLoaded: false,
            Degraded: true,
            DegradedReason: $"full physical RAM capture unavailable: {whyFullFailed}",
            PartialDumps: dumps);

    private static string StderrSnippet(string stderr)
    {
        var s = stderr.Trim();
        if (s.Length == 0)
            return "";
        return $" — stderr: '{(s.Length > 200 ? s[..200] + "…" : s)}'";
    }

    private static async Task ChmodExecAsync(string moduleId, string binaryPath, CollectionContext context, CancellationToken ct)
    {
        var chmod = ChmodPaths.FirstOrDefault(File.Exists);
        if (chmod is null)
            throw new InvalidOperationException("chmod not found at /bin/chmod or /usr/bin/chmod — cannot set exec bit on the extracted acquirer.");
        await ProcessRunner.RunAsync(chmod, new[] { "+x", binaryPath }, moduleId, "RAM Acquirer chmod", context.Footprint, ct, TimeSpan.FromSeconds(10));
    }

    /// <summary>Off-target exec folder under <paramref name="outputDir"/> (tmpfs on FAT media); shared with PdfPageRender's helper staging.</summary>
    internal static (string Dir, bool UsedTmpfs) ChooseWorkDir(string outputDir, string prefix = "forensight-acquirer-")
    {
        // Default: off-target output working dir. Fallback: RAM-backed tmpfs if it exists AND the
        // output media is FAT/exFAT (no Unix exec bit to chmod). Detecting noexec authoritatively
        // requires an exec attempt; the format check is the cheap, honest pre-filter.
        var work = Path.Combine(outputDir, "." + prefix + Guid.NewGuid().ToString("N")[..8]);
        if (!OperatingSystem.IsWindows() && Directory.Exists(TmpfsFallback) && IsExecHostileFilesystem(outputDir))
            return (Path.Combine(TmpfsFallback, prefix + Guid.NewGuid().ToString("N")[..8]), true);
        return (work, false);
    }

    private static bool IsExecHostileFilesystem(string dir)
    {
        try
        {
            // Resolve the volume ACTUALLY backing dir (longest-prefix mount), not Path.GetPathRoot
            // which returns "/" for any Unix path → would read the boot volume's format, not the USB's.
            var drive = RamCapacityCheck.ResolveDrive(dir);
            return drive is not null && drive.DriveFormat.Contains("FAT", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    private static string Gib(long bytes) => $"{bytes / 1024.0 / 1024.0 / 1024.0:0.00} GiB";

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { /* best-effort purge */ }
    }

    // Returns whether the dir is actually gone — a silently-swallowed failure would let the report
    // claim a purge that did not happen (H3).
    private static bool TryDeleteDir(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); } catch { /* disclosed by the caller */ }
        return !Directory.Exists(path);
    }
}
