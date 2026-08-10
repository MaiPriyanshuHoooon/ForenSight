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
    Func<string, bool, IReadOnlyList<string>> BuildArgs);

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
/// Embed-extract-run-purge orchestration for a vendored physical-memory acquirer
/// (docs/gateways/ram-acquisition.md §4 Option C + §6.1, LOCKED). Resolves the acquirer from EITHER
/// an embedded resource (AVML/WinPmem are now embedded, see the .csproj) OR the USB sidecar dir; if
/// BOTH are somehow absent this SKIPS WITH FULL DISCLOSURE — an honest "acquirer not provisioned"
/// degraded outcome, never a throw, never a faked image (the Gateway #4 YARA-CLI absent posture,
/// kept for the missing-resource case). The embedded binaries are Linux x86-64 (avml) / Windows
/// x86-64 (winpmem.exe): on a macOS arm64 host they extract but cannot exec, degrading honestly.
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
    // ISN'T in the shipped manifest; production always uses this default (real avml/winpmem pins).
    private static readonly Func<string, string, (bool Allowed, string Detail)> DefaultIntegrityVerifier =
        (name, sha256) => Licensing.AcquirerManifest.VerifyDigest(name, sha256);

    public static async Task<AcquireOutcome> AcquireAsync(
        string moduleId, AcquirerSpec spec, CollectionContext context, CancellationToken ct,
        Func<string, string, (bool Allowed, string Detail)>? integrityVerifier = null,
        CapacityDecision? forcedCapacity = null)
    {
        // Up-front elevation disclosure (§6 Q1 "elevation-gated + disclosed"): physical RAM capture
        // needs admin/root to load the driver/module and read physical memory. Reuse the same
        // privilege signal the scan-start log + manifest already use (Environment.IsPrivilegedProcess)
        // — no new probe. Stated before any work so a report reader sees the requirement, not just
        // the manifest's after-the-fact `elevated` field.
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"RAM: {spec.Os} physical RAM capture REQUIRES elevation (admin/root) — this process is " +
            $"{(Environment.IsPrivilegedProcess ? "ELEVATED" : "NOT elevated")}. Elevation ≠ installation; it is a " +
            "runtime requirement, disclosed here.");

        // (1) Resolve the vendored acquirer — embedded resource OR USB sidecar. Absent → disclosed skip.
        var (resourceStream, sidecarPath) = ResolveAcquirer(spec, context.SidecarBaseDirectory);
        if (resourceStream is null && sidecarPath is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"RAM: {spec.Os} physical capture SKIPPED — the vendored acquirer for '{spec.Mechanism}' is not " +
                $"provisioned (neither embedded resource '{spec.EmbeddedResourceName}' nor USB sidecar " +
                $"'{spec.SidecarRelativePath}' is present). AVML/WinPmem are redistributable but lab-side USB " +
                "provisioning, out of this build's scope — an absent acquirer is a normal shape, not a " +
                "failure. No image was produced; no kernel code was loaded.");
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
                $"RAM: {spec.Os} physical capture HARD-REFUSED — free space on the --output destination " +
                $"('{context.OutputDirectory}') could not be determined; refusing to start a multi-GB capture " +
                "that might fail mid-write (never start-and-fail). No kernel code was loaded.");
            return new AcquireOutcome(spec.Os, spec.Mechanism, spec.Format, false, true,
                "destination free space undeterminable — capture refused pre-flight.");
        }

        var capacity = forcedCapacity ?? RamCapacityCheck.Decide(ramBytes, freeBytes, spec.SupportsCompression);
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"RAM: pre-flight capacity check — RAM≈{Gib(ramBytes)} (size probe: {ramSource}), " +
            $"required≈{Gib(capacity.RequiredBytes)}, destination free={Gib(freeBytes)} → {capacity.Verdict}.");
        if (capacity.Verdict == CapacityVerdict.HardRefuse)
        {
            resourceStream?.Dispose();
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"RAM: {spec.Os} physical capture HARD-REFUSED — even a compressed image (≈{Gib(capacity.CompressedEstimateBytes)}) " +
                $"exceeds the {Gib(freeBytes)} free on '{context.OutputDirectory}'. Free space or use larger external " +
                "media, then retry (never start-and-fail). No kernel code was loaded.");
            return new AcquireOutcome(spec.Os, spec.Mechanism, spec.Format, false, true,
                $"insufficient destination free space (need ≈{Gib(capacity.RequiredBytes)} raw / ≈{Gib(capacity.CompressedEstimateBytes)} compressed, have {Gib(freeBytes)})");
        }

        // (3) Extract → verify self-integrity (signed manifest) → chmod +x → run (acquirer writes the
        // file) → hash the persisted file → validate → purge. Real on Linux/Windows hosts; on macOS
        // arm64 the extracted wrong-arch binary fails to exec and degrades honestly.
        return await ExtractRunPurgeAsync(moduleId, spec, context, resourceStream, sidecarPath, capacity,
            integrityVerifier ?? DefaultIntegrityVerifier, ct);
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
                $"RAM: extracted the '{spec.Mechanism}' acquirer '{binaryName}' sha256={acquirerHash.Sha256Hex} to " +
                $"'{extractedBinary}' ({(usedTmpfs ? "RAM-backed tmpfs fallback — output media rejected exec" : "off-target output working dir")}, " +
                $" — never the target's persistent disk; purged after the run. Manifest check: {verifyDetail}");
            if (!cleared)
            {
                // Tamper/mismatch — refuse to exec the swapped binary. Plain degraded outcome (NOT the
                // minidump consolation): a self-integrity refusal must read unmistakably as a refusal.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"RAM: {spec.Os} physical capture REFUSED — {verifyDetail} The acquirer was NOT executed " +
                    "because its self-integrity check did not pass.");
                return new AcquireOutcome(spec.Os, spec.Mechanism, spec.Format, DriverOrModuleLoaded: false,
                    Degraded: true, DegradedReason: $"acquirer self-integrity refusal — {verifyDetail}");
            }

            if (!OperatingSystem.IsWindows())
                await ChmodExecAsync(moduleId, extractedBinary, context, ct);

            if (spec.LoadsKernelCode)
                context.Footprint.Record(FootprintKind.Elevation, moduleId,
                    $"RAM: {spec.Os} physical capture loads KERNEL CODE — the '{spec.Mechanism}' acquirer's own " +
                    "signed driver/module is loaded to read physical memory. This is an affirmative kernel-state " +
                    "change on the target (service/module registration + load/unload). Disclosed openly — this is " +
                    "the ONE module that cannot be zero-footprint on the target.");

            // The acquirer WRITES THE IMAGE FILE ITSELF to the off-target destination (AVML/WinPmem
            // are file-output tools, not stdout streamers) — we then hash the persisted file (§6 Q4,
            // resolves deferral-D). CWD is pinned to workDir so any relative-path write also stays
            // off-target.
            var compress = capacity.Verdict == CapacityVerdict.OkCompressed;
            var (exit, stderr) = await RunAcquirerAsync(moduleId, spec, extractedBinary, workDir, imagePath, compress, context, ct);

            string? failure =
                exit != 0 ? $"acquirer exited {exit} (on Windows: WinPmem driver likely blocked by HVCI/VBS/Secured-core){StderrSnippet(stderr)}"
                : !File.Exists(imagePath) ? "acquirer exited 0 but wrote no image file"
                : null;

            if (failure is null)
            {
                var hash = await ImageHasher.HashFileAsync(imagePath, ct);
                // Zero-byte safety net (§4/§6 "never a fake/zero-byte image"): exit 0 but an empty
                // image (e.g. a mis-wired output arg) must NOT be a success. ponytail: hard 0-byte
                // floor only — a GB-scale plausibility floor needs the real binary's minimum-size
                // behaviour, §17 provisioning round.
                if (hash.ByteCount == 0)
                    failure = "acquirer exited 0 but produced a 0-byte image (empty capture)";
                else
                {
                    await ImageHasher.WriteSidecarsAsync(imagePath, hash, ct);
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"RAM: {spec.Os} physical image written by the acquirer to '{imagePath}' ({Gib(hash.ByteCount)}, {spec.Format}{degradedNote}) " +
                        $"— hashed over the PERSISTED file: sha256={hash.Sha256Hex}, md5={hash.Md5Hex}. External destination only.");
                    captureSucceeded = true; // only now is the image a keeper — any failure above purges it
                    return new AcquireOutcome(spec.Os, spec.Mechanism, spec.Format, spec.LoadsKernelCode, Degraded: false,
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
            embedded?.Dispose(); // dispose the embedded-resource stream even if an early copy threw
            // Purge the extracted binary regardless of outcome (§6.1 try/finally).
            TryDelete(extractedBinary);
            TryDeleteDir(workDir);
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
    /// AVML/WinPmem write the file THEMSELVES (they are file-output tools, not stdout streamers, so
    /// deferral-D's stdout ambiguity is gone). Via <see cref="ProcessRunner"/> for its arg-array +
    /// footprint + kill hardening, with CWD pinned to the off-target work dir; no timeout (a real
    /// multi-GB capture legitimately takes minutes). Returns exit code + stderr; the caller hashes the
    /// persisted file.</summary>
    private static async Task<(int Exit, string StdErr)> RunAcquirerAsync(
        string moduleId, AcquirerSpec spec, string binaryPath, string workDir, string imagePath, bool compress, CollectionContext context, CancellationToken ct)
    {
        var args = spec.BuildArgs(imagePath, compress);
        var (exit, _, stderr) = await ProcessRunner.RunAsync(
            binaryPath, args, moduleId, "RAM Acquire", context.Footprint, ct, timeout: null, workingDirectory: workDir);
        return (exit, stderr);
    }

    /// <summary>Degrade path for a failed full physical capture. On Windows (runtime-gated) it tries
    /// the §8.3 process-minidump consolation; everywhere else it is an honest degraded manifest.
    /// Never a full-capture-looking success.</summary>
    private static async Task<AcquireOutcome> FailureOutcomeAsync(
        string moduleId, AcquirerSpec spec, CollectionContext context, string why, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"RAM: {spec.Os} FULL physical capture DEGRADED — {why}. No usable full RAM image was produced.");

        // Windows §8.3 minidump fallback — runtime-gated so non-Windows never enters the P/Invoke.
        if (spec.Os == HostOs.Windows && OperatingSystem.IsWindows())
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "RAM: falling back to a selective-process MINIDUMP (PARTIAL — process memory only, " +
                "NOT a full physical RAM image). This is a labeled degraded consolation, never the deliverable.");
            var dumps = await Windows.WindowsMinidumpFallback.CaptureAsync(moduleId, context, ct);
            return BuildMinidumpOutcome(why, dumps);
        }

        // Attribute an unprivileged failure to likely-missing-elevation (honest "likely", not certain).
        var reason = Environment.IsPrivilegedProcess
            ? $"acquirer run failed: {why}"
            : $"acquirer run failed: {why} — likely missing elevation (physical RAM capture requires admin/root; this process is not elevated)";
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
            Mechanism: "Windows process minidump (PARTIAL — not full physical RAM)",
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

    private static (string Dir, bool UsedTmpfs) ChooseWorkDir(string outputDir)
    {
        // Default: off-target output working dir. Fallback: RAM-backed tmpfs if it exists AND the
        // output media is FAT/exFAT (no Unix exec bit to chmod). Detecting noexec authoritatively
        // requires an exec attempt; the format check is the cheap, honest pre-filter.
        var work = Path.Combine(outputDir, ".forensight-acquirer-" + Guid.NewGuid().ToString("N")[..8]);
        if (!OperatingSystem.IsWindows() && Directory.Exists(TmpfsFallback) && IsExecHostileFilesystem(outputDir))
            return (Path.Combine(TmpfsFallback, "forensight-acquirer-" + Guid.NewGuid().ToString("N")[..8]), true);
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

    private static void TryDeleteDir(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); } catch { /* best-effort purge */ }
    }
}
