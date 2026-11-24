using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Exercises <see cref="MemoryAcquirerRunner"/>'s embed-extract-run-purge machinery directly
/// (docs/decisions/ram-acquisition.md §4 Option C + §6.1) against a SYNTHETIC vendored-acquirer
/// stand-in — a tiny shell script that emits a fixed byte string to stdout — because no real
/// AVML/WinPmem binary is checked into this repo (§17 lab-side USB provisioning, out of this
/// build's scope). This is the only way to exercise the "acquirer present" code path at all:
/// <see cref="RamAcquisitionModuleTests"/> covers the real, honest "absent" state of every
/// deployed host right now.
///
/// The capacity gate (<see cref="RamCapacityCheck"/>) runs against this REAL machine's actual
/// RAM/free-space — not mockable in-process — so each present-acquirer test first predicts the
/// verdict the same way the runner will and asserts the invariants that hold for whichever branch
/// actually fires, making the test deterministic across hosts instead of assuming a specific
/// machine shape.
/// </summary>
public sealed class MemoryAcquirerRunnerTests
{
    private const string FixtureContent = "FORENSIGHT-SYNTHETIC-RAM-IMAGE-FIXTURE-0123456789ABCDEF";
    // The runner execs this fixture directly, so on Windows it has to be a .cmd batch file — a #!/bin/sh script is not executable there.
    private static readonly string SidecarRelPath =
        OperatingSystem.IsWindows() ? "acquirers/fake-ram-acquirer.cmd" : "acquirers/fake-ram-acquirer";

    // Permissive stand-in for the Ed25519-signed acquirer manifest check, so the synthetic acquirer
    // (which is not pinned in the shipped manifest) can reach the run/hash/purge path under test.
    private static readonly Func<string, string, (bool Allowed, string Detail)> AllowAll =
        (_, _) => (true, "test verifier: allowed");

    [Fact]
    public async Task Default_manifest_verifier_refuses_to_exec_an_unpinned_synthetic_acquirer()
    {
        // With the REAL default verifier (the embedded Ed25519-signed manifest, which pins only the
        // shipped avml/winpmem), an unpinned synthetic acquirer must be REFUSED before exec — the
        // folded Gateway #7 M1 refuse-to-exec. Nothing runs, nothing is left under --output.
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var ctx = Context(output, sidecar, footprint);
        var spec = FakeSpec(sidecar.Path, provision: true, exitCode: 0);

        var outcome = await MemoryAcquirerRunner.AcquireAsync("crossplatform.ramacquisition", spec, ctx, CancellationToken.None, forcedCapacity: Roomy);

        Assert.True(outcome.Degraded);
        Assert.Contains("self-integrity refusal", outcome.DegradedReason);
        Assert.False(outcome.DriverOrModuleLoaded);
        Assert.Null(outcome.DestinationPath);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("refused") && e.Detail.Contains("self-integrity"));
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
    }

    [Fact]
    public async Task Absent_acquirer_returns_a_disclosed_degraded_outcome_and_writes_nothing_under_output()
    {
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory(); // empty — no acquirers/ subfolder at all
        var footprint = new FootprintLog();
        var ctx = Context(output, sidecar, footprint);

        var spec = FakeSpec(sidecar.Path, provision: false, exitCode: 0);
        var outcome = await MemoryAcquirerRunner.AcquireAsync("crossplatform.ramacquisition", spec, ctx, CancellationToken.None, forcedCapacity: Roomy);

        Assert.True(outcome.Degraded);
        Assert.Contains("not provisioned", outcome.DegradedReason);
        Assert.False(outcome.DriverOrModuleLoaded);
        Assert.Null(outcome.DestinationPath);
        Assert.Null(outcome.ByteCount);
        Assert.Empty(Directory.GetFileSystemEntries(output.Path)); // nothing written anywhere under --output
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("not provisioned"));
        // §6 Q1: physical capture discloses its elevation requirement up front, before any work.
        Assert.Contains(footprint.Snapshot(), e =>
            e.Kind == FootprintKind.Elevation && e.Detail.Contains("requires elevation"));
    }

    [Fact]
    public async Task Present_acquirer_that_succeeds_hashes_the_persisted_file_and_purges_the_extracted_binary()
    {
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var ctx = Context(output, sidecar, footprint);
        var spec = FakeSpec(sidecar.Path, provision: true, exitCode: 0);

        // Synthetic acquirer isn't in the shipped signed manifest, so pass a permissive verifier to
        // reach the run/hash/purge path under test. The DEFAULT (real manifest) refusal is asserted
        // separately in Default_manifest_verifier_refuses_to_exec_an_unpinned_synthetic_acquirer.
        var outcome = await MemoryAcquirerRunner.AcquireAsync("crossplatform.ramacquisition", spec, ctx, CancellationToken.None, AllowAll, Roomy);

        // Happy path: the image landed under --output, hashed on write in one pass, extracted
        // binary + its scratch work dir purged regardless of the successful outcome (§6.1).
        Assert.False(outcome.Degraded);
        Assert.NotNull(outcome.DestinationPath);
        Assert.True(outcome.DriverOrModuleLoaded); // spec.LoadsKernelCode = true

        var expectedBytes = Encoding.ASCII.GetBytes(FixtureContent);
        Assert.Equal(expectedBytes.LongLength, outcome.ByteCount);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(expectedBytes)).ToLowerInvariant(), outcome.Sha256);
        Assert.Equal(Convert.ToHexString(MD5.HashData(expectedBytes)).ToLowerInvariant(), outcome.Md5);

        var entries = Directory.GetFileSystemEntries(output.Path);
        // ONLY the image + its TWO sidecars (.sha256, .md5) remain under --output — no leftover
        // extracted binary, no leftover scratch work dir (the one place this module writes off-target).
        Assert.Equal(3, entries.Length);
        Assert.Contains(outcome.DestinationPath, entries);
        Assert.Contains(outcome.DestinationPath + ".sha256", entries);
        Assert.Contains(outcome.DestinationPath + ".md5", entries);

        // Each sidecar is a single GNU-coreutils "<hex>  <filename>" line — independently
        // `sha256sum -c` / `md5sum -c` parseable (the SHA file carries ONLY the sha, the MD5 file
        // ONLY the md5), never the two mixed into one file that either -c would reject.
        var name = Path.GetFileName(outcome.DestinationPath!);
        Assert.Equal($"{outcome.Sha256}  {name}\n", await File.ReadAllTextAsync(outcome.DestinationPath + ".sha256"));
        Assert.Equal($"{outcome.Md5}  {name}\n", await File.ReadAllTextAsync(outcome.DestinationPath + ".md5"));

        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("extracted the"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("loads kernel code")); // LoadsKernelCode disclosure
        // M1 chain-of-custody: the extracted acquirer's own SHA-256 is footprint-logged before spawn.
        var acquirerSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(
            Path.Combine(sidecar.Path, SidecarRelPath.Replace('/', Path.DirectorySeparatorChar))))).ToLowerInvariant();
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains($"sha256={acquirerSha}") && e.Detail.Contains("extracted the"));
    }

    [Fact]
    public async Task Present_acquirer_that_exits_nonzero_degrades_cleanly_and_leaves_nothing_under_output()
    {
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var ctx = Context(output, sidecar, footprint);
        var spec = FakeSpec(sidecar.Path, provision: true, exitCode: 7);

        // Synthetic acquirer isn't in the shipped signed manifest, so pass a permissive verifier to
        // reach the run/hash/purge path under test. The DEFAULT (real manifest) refusal is asserted
        // separately in Default_manifest_verifier_refuses_to_exec_an_unpinned_synthetic_acquirer.
        var outcome = await MemoryAcquirerRunner.AcquireAsync("crossplatform.ramacquisition", spec, ctx, CancellationToken.None, AllowAll, Roomy);

        Assert.True(outcome.Degraded);

        Assert.Contains("run failed", outcome.DegradedReason);
        if (!Environment.IsPrivilegedProcess)
            Assert.Contains("this process is not elevated", outcome.DegradedReason);

        // Whether the gate refused pre-flight or the acquirer ran and failed, the try/finally
        // purge must leave --output with NOTHING orphaned — no extracted binary, no scratch dir,
        // and (per docs/decisions/ram-acquisition.md §6 Q3/§4 "never a fake/zero-byte image") no
        // partial image file either.
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
    }

    [Fact]
    public async Task Present_acquirer_that_exits_zero_but_writes_a_zero_byte_image_degrades_never_a_bogus_success()
    {
        // The exit-0-but-empty-file case (e.g. a mis-wired output arg) is a distinct failure mode
        // from a non-zero exit — MemoryAcquirerRunner's 0-byte safety net (docs/decisions/
        // ram-acquisition.md §4/§6 "never a fake/zero-byte image") must still degrade, not report a
        // hashed "success" over an empty file.
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var ctx = Context(output, sidecar, footprint);
        var spec = FakeSpecZeroByteImage(sidecar.Path);

        // Synthetic acquirer isn't in the shipped signed manifest, so pass a permissive verifier to
        // reach the run/hash/purge path under test. The DEFAULT (real manifest) refusal is asserted
        // separately in Default_manifest_verifier_refuses_to_exec_an_unpinned_synthetic_acquirer.
        var outcome = await MemoryAcquirerRunner.AcquireAsync("crossplatform.ramacquisition", spec, ctx, CancellationToken.None, AllowAll, Roomy);

        Assert.True(outcome.Degraded);

        Assert.Contains("0-byte", outcome.DegradedReason);
        Assert.Null(outcome.DestinationPath);
        Assert.Null(outcome.Sha256);
        Assert.Null(outcome.ByteCount);

        // Never a bogus success left on disk: the empty image (and any orphaned .sha256) is purged.
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
    }

    [Fact]
    public async Task Hard_refuse_verdict_never_extracts_or_runs_the_acquirer_and_leaves_output_untouched()
    {
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();
        var ctx = Context(output, sidecar, footprint);
        var spec = FakeSpec(sidecar.Path, provision: true, exitCode: 0);

        var outcome = await MemoryAcquirerRunner.AcquireAsync("crossplatform.ramacquisition", spec, ctx, CancellationToken.None, AllowAll, NoRoom);

        Assert.True(outcome.Degraded);
        Assert.Contains("insufficient destination free space", outcome.DegradedReason);
        Assert.False(outcome.DriverOrModuleLoaded);
        Assert.Null(outcome.DestinationPath);
        Assert.Null(outcome.Sha256);
        Assert.Empty(Directory.GetFileSystemEntries(output.Path));
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("extracted the"));
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("loads kernel code"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("RAM capture was refused because"));
    }

    // ---- helpers ----

    private static AcquirerSpec FakeSpecZeroByteImage(string sidecarBaseDir)
    {
        var full = Path.Combine(sidecarBaseDir, SidecarRelPath.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        // Creates the destination file but writes nothing to it, then exits 0 — the exit-0/0-byte-file failure mode, distinct from a non-zero exit or a missing file entirely.
        File.WriteAllText(full, OperatingSystem.IsWindows()
            ? "@echo off\r\ntype nul > \"%~1\"\r\nexit /b 0\r\n"
            : "#!/bin/sh\n: > \"$1\"\nexit 0\n");

        return new AcquirerSpec(
            HostOs.Linux,
            Mechanism: "Synthetic test-fixture acquirer (NOT AVML/WinPmem)",
            Format: "raw",
            EmbeddedResourceName: "ForenSight.Tests.Fixtures.DoesNotExist",
            SidecarRelativePath: SidecarRelPath,
            ImageFileName: "fixture-memory.raw",
            LoadsKernelCode: true,
            SupportsCompression: false,
            BuildArgs: (dest, _) => new[] { dest });
    }

    private static readonly CapacityDecision Roomy =
        new(CapacityVerdict.OkUncompressed, RequiredBytes: 1024, FreeBytes: 1L << 40, CompressedEstimateBytes: 512);

    private static readonly CapacityDecision NoRoom =
        new(CapacityVerdict.HardRefuse, RequiredBytes: 1L << 40, FreeBytes: 4096, CompressedEstimateBytes: 1L << 39);

    private static CollectionContext Context(TempDirectory output, TempDirectory sidecar, FootprintLog footprint) =>
        new()
        {
            TargetPath = "/unused",
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = sidecar.Path,
        };

    private static AcquirerSpec FakeSpec(string sidecarBaseDir, bool provision, int exitCode)
    {
        if (provision)
        {
            var full = Path.Combine(sidecarBaseDir, SidecarRelPath.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            // The acquirer WRITES THE IMAGE FILE ITSELF to the dest path — AVML/WinPmem are file-output tools, not stdout streamers. Runner then hashes the persisted file.
            // The batch "<nul set /p" idiom writes the payload with no trailing newline (matching printf '%s'), and the explicit exit /b 0 is required because set /p leaves errorlevel 1 on EOF stdin.
            var script = OperatingSystem.IsWindows()
                ? (exitCode == 0
                    ? $"@echo off\r\n<nul set /p \"={FixtureContent}\" > \"%~1\"\r\nexit /b 0\r\n"
                    : $"@echo off\r\nexit /b {exitCode}\r\n")
                : (exitCode == 0
                    ? $"#!/bin/sh\nprintf '%s' '{FixtureContent}' > \"$1\"\n"
                    : $"#!/bin/sh\nexit {exitCode}\n");
            File.WriteAllText(full, script);
        }

        return new AcquirerSpec(
            HostOs.Linux,
            Mechanism: "Synthetic test-fixture acquirer (NOT AVML/WinPmem)",
            Format: "raw",
            EmbeddedResourceName: "ForenSight.Tests.Fixtures.DoesNotExist", // never a real embedded resource
            SidecarRelativePath: SidecarRelPath,
            ImageFileName: "fixture-memory.raw",
            LoadsKernelCode: true,
            SupportsCompression: false,
            BuildArgs: (dest, _) => new[] { dest });
    }

    [Fact]
    public void BuildMinidumpOutcome_labels_the_windows_fallback_unmistakably_as_partial_never_a_full_image()
    {
        var dumps = new[] { "lsass(660) → minidump-lsass-660.dmp sha256=deadbeef", "chrome(1234) → minidump-chrome-1234.dmp sha256=cafef00d" };

        var outcome = MemoryAcquirerRunner.BuildMinidumpOutcome("WinPmem driver blocked by HVCI/VBS", dumps);

        Assert.True(outcome.Degraded);
        Assert.Equal("Windows process minidump (partial — not full physical RAM)", outcome.Mechanism);
        Assert.False(outcome.DriverOrModuleLoaded);
        Assert.StartsWith("full physical RAM capture unavailable:", outcome.DegradedReason);
        Assert.Contains("WinPmem driver blocked by HVCI/VBS", outcome.DegradedReason);
        Assert.Equal(dumps, outcome.PartialDumps);
        // A partial minidump is NEVER a single full image — no image filename/hash/byte count.
        Assert.Null(outcome.DestinationPath);
        Assert.Null(outcome.ByteCount);
        Assert.Null(outcome.Sha256);
    }

    // ---- ForenRam in-stream digest (Windows): parse, length gate, fallback ----

    private const string Sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    private const string Md5 = "098f6bcd4621d373cade4e832627b4f6";

    private static string LoaderStdout(string hashLine) =>
        "forenram: loaded from E:\\w\\forenram_drv.sys\r\n" +
        "   5%  536870912 / 10737418240 bytes\r\n" +
        "forenram: wrote E:\\memory.raw -- 10 of 10 bytes read, 11553210368 byte image, in 70.1s (146.2 MiB/s)\r\n" +
        "forenram: timing read_busy=20.1s write_busy=66.0s sha256_busy=9.8s md5_busy=17.2s wall=70.1s read_mib_s=500.0 write_mib_s=152.0\r\n" +
        hashLine + "\r\n" +
        "forenram: unloaded and deregistered\r\n";

    [Fact]
    public void ForenRam_hash_line_is_parsed_and_used_when_it_covers_the_whole_file()
    {
        var stdout = LoaderStdout($"forenram: hash sha256={Sha} md5={Md5} bytes=11553210368");
        var (hash, reason) = MemoryAcquirerRunner.InStreamHash(HostOs.Windows, stdout, 11553210368);
        Assert.Null(reason);
        Assert.Equal(new ImageHashResult(11553210368, Sha, Md5), hash);
    }

    [Theory]
    [InlineData("forenram: hash sha256=ZZ md5=098f6bcd4621d373cade4e832627b4f6 bytes=1")]
    [InlineData("forenram: hash sha256=9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08 md5=098f6bcd4621d373cade4e832627b4f6 bytes=1")]
    [InlineData("forenram: hash sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 md5=098f6bcd bytes=1")]
    [InlineData("forenram: hash sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 md5=098f6bcd4621d373cade4e832627b4f6 bytes=")]
    [InlineData("forenram: hash sha256=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 md5=098f6bcd4621d373cade4e832627b4f6 bytes=0")]
    [InlineData("forenram: in-stream hash unavailable (BCrypt failure) -- the caller must hash the file")]
    public void Malformed_or_missing_hash_line_falls_back_to_rehashing_the_file(string line)
    {
        var (hash, reason) = MemoryAcquirerRunner.InStreamHash(HostOs.Windows, LoaderStdout(line), 1);
        Assert.Null(hash);
        Assert.Equal("the acquirer reported no in-stream digest", reason);
    }

    [Fact]
    public void A_repeated_hash_line_is_ambiguous_and_falls_back()
    {
        var line = $"forenram: hash sha256={Sha} md5={Md5} bytes=4096";
        Assert.Null(MemoryAcquirerRunner.InStreamHash(HostOs.Windows, LoaderStdout(line + "\r\n" + line), 4096).Hash);
    }

    [Fact]
    public void Length_mismatch_between_digest_and_file_falls_back_and_says_why()
    {
        var stdout = LoaderStdout($"forenram: hash sha256={Sha} md5={Md5} bytes=8192");
        var (hash, reason) = MemoryAcquirerRunner.InStreamHash(HostOs.Windows, stdout, 4096);
        Assert.Null(hash);
        Assert.Contains("covers 8192 bytes but the file is 4096 bytes", reason);
    }

    [Fact]
    public void Off_windows_the_hash_line_is_ignored_and_no_fallback_reason_is_given()
    {
        var stdout = LoaderStdout($"forenram: hash sha256={Sha} md5={Md5} bytes=4096");
        Assert.Equal((null, null), MemoryAcquirerRunner.InStreamHash(HostOs.Linux, stdout, 4096));
    }

    [Fact]
    public void Throughput_lines_are_extracted_for_the_footprint()
    {
        var t = MemoryAcquirerRunner.AcquirerThroughput(LoaderStdout(""));
        Assert.NotNull(t);
        Assert.Contains("forenram: wrote ", t);
        Assert.Contains("write_busy=66.0s", t);
        Assert.DoesNotContain("unloaded", t);
        Assert.Null(MemoryAcquirerRunner.AcquirerThroughput("avml: done\n"));
    }

    // ---- End-to-end through AcquireAsync: a Windows-labelled spec with a sh stand-in (the os gate is the spec's, so this runs off Windows) ----

    private static readonly byte[] E2eImage = Encoding.ASCII.GetBytes(FixtureContent);

    private async Task<(AcquireOutcome Outcome, FootprintLog Log, string Dir)> RunWindowsSpecAsync(string imageShell, string hashLine, HostOs os = HostOs.Windows)
    {
        var output = new TempDirectory();
        var sidecar = new TempDirectory();
        var log = new FootprintLog();
        var full = Path.Combine(sidecar.Path, "acquirers", "fake-ram-acquirer");
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, $"#!/bin/sh\n{imageShell}\necho 'forenram: wrote x -- in 1.0s'\necho 'forenram: timing read_busy=1.0s write_busy=2.0s wall=2.0s'\n{hashLine}\n");
        var spec = new AcquirerSpec(os, "Synthetic", "raw", "ForenSight.Tests.Fixtures.DoesNotExist", "acquirers/fake-ram-acquirer",
            "fixture-memory.raw", LoadsKernelCode: false, SupportsCompression: false, BuildArgs: (dest, _) => new[] { dest });
        var o = await MemoryAcquirerRunner.AcquireAsync("crossplatform.ramacquisition", spec, Context(output, sidecar, log), CancellationToken.None, AllowAll, Roomy);
        return (o, log, output.Path);
    }

    private static string ImageSh => $"printf '%s' '{FixtureContent}' > \"$1\"";

    [Fact]
    public async Task InStream_digest_matching_the_file_length_is_trusted_and_sidecars_match_it()
    {
        if (OperatingSystem.IsWindows()) return;
        var sha = Convert.ToHexString(SHA256.HashData(E2eImage)).ToLowerInvariant();
        var md5 = Convert.ToHexString(MD5.HashData(E2eImage)).ToLowerInvariant();
        var (o, log, dir) = await RunWindowsSpecAsync(ImageSh, $"echo 'forenram: hash sha256={sha} md5={md5} bytes={E2eImage.Length}'");
        Assert.False(o.Degraded);
        Assert.Equal((sha, md5), (o.Sha256, o.Md5));
        Assert.Equal($"{sha}  fixture-memory.raw\n", File.ReadAllText(o.DestinationPath + ".sha256"));
        Assert.Equal($"{md5}  fixture-memory.raw\n", File.ReadAllText(o.DestinationPath + ".md5"));
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("hashed IN-STREAM") && e.Detail.Contains("not re-read from disk"));
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("acquirer timing") && e.Detail.Contains("write_busy=2.0s"));
    }

    [Fact]
    public async Task Wrong_digest_with_correct_length_is_trusted_without_a_reread_by_design()
    {
        if (OperatingSystem.IsWindows()) return;
        // Documents design behaviour: only LENGTH is cross-checked, so a lying/buggy loader's digest becomes the manifest hash and sidecar.
        var (o, _, _) = await RunWindowsSpecAsync(ImageSh, $"echo 'forenram: hash sha256={Sha} md5={Md5} bytes={E2eImage.Length}'");
        Assert.False(o.Degraded);
        Assert.Equal(Sha, o.Sha256);
        Assert.NotEqual(Convert.ToHexString(SHA256.HashData(E2eImage)).ToLowerInvariant(), o.Sha256);
    }

    [Fact]
    public async Task Length_mismatch_end_to_end_rehashes_the_file_and_discloses_why()
    {
        if (OperatingSystem.IsWindows()) return;
        var (o, log, _) = await RunWindowsSpecAsync(ImageSh, $"echo 'forenram: hash sha256={Sha} md5={Md5} bytes={E2eImage.Length + 1}'");
        Assert.Equal(Convert.ToHexString(SHA256.HashData(E2eImage)).ToLowerInvariant(), o.Sha256);
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("re-read to hash it since") && e.Detail.Contains("covers"));
    }

    [Fact]
    public async Task Non_windows_spec_ignores_a_correct_hash_line_and_rehashes()
    {
        if (OperatingSystem.IsWindows()) return;
        var (o, log, _) = await RunWindowsSpecAsync(ImageSh, $"echo 'forenram: hash sha256={Sha} md5={Md5} bytes={E2eImage.Length}'", HostOs.Linux);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(E2eImage)).ToLowerInvariant(), o.Sha256);
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("hashed over the persisted file") && !e.Detail.Contains("IN-STREAM") && !e.Detail.Contains("re-read to hash"));
    }

    [Fact]
    public async Task Zero_byte_image_still_fails_even_if_the_loader_claims_a_digest()
    {
        if (OperatingSystem.IsWindows()) return;
        var (o, _, dir) = await RunWindowsSpecAsync(": > \"$1\"", $"echo 'forenram: hash sha256={Sha} md5={Md5} bytes=0'");
        Assert.True(o.Degraded);
        Assert.Contains("0-byte", o.DegradedReason);
        Assert.Empty(Directory.GetFileSystemEntries(dir));
    }
}
