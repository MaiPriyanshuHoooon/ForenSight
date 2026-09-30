using System.Security.Cryptography;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// REGRESSION for the raw-device alignment bug the gate's own end-to-end demo carve caught (2026-09-29):
/// carving a real image FILE worked perfectly (byte-identical recoveries), but carving the SAME bytes
/// through the raw character device produced 0-byte or truncated bodies, and one format (JPEG, whose
/// detection walks the stream structurally) was not even found. Root cause was
/// <c>AlignedDeviceStream.TryWrap</c> probing block size SMALLEST-first at offset 0 — trivially aligned
/// to every power of two, so a 512-byte probe there can never distinguish "this device needs
/// 512-alignment" from "this device needs 4,096-alignment and offset 0 satisfies both by accident". Fixed
/// by probing largest-first (see <c>AlignedDeviceStream.TryWrap</c>'s own doc for the measured proof).
///
/// This test is the one <see cref="ApfsHdiutilFixtureTests"/> makes for the file path, run against the
/// raw device instead: attach a real image mounted (to plant and delete real files through the OS),
/// detach, reattach WITHOUT mounting (<c>-nomount</c> — no sudo needed, verified: the resulting
/// <c>/dev/rdiskN</c> is owned by the invoking user), then drive the REAL <see cref="CarvingModule"/>
/// against that raw device in both scopes and assert the carved bodies are byte-identical (SHA-256) to
/// the known originals. macOS only; always detaches, even on assertion failure.
/// </summary>
public sealed class ApfsRawDeviceCarveTests
{
    [Fact]
    public async Task Raw_device_carve_recovers_deleted_files_byte_identical_in_both_scopes()
    {
        if (!OperatingSystem.IsMacOS()) return;

        var scratch = Path.Combine(Path.GetTempPath(), "forensight-apfs-rawcarve-" + Guid.NewGuid().ToString("N")[..8]);
        var mountPoint = Path.Combine(scratch, "mnt");
        Directory.CreateDirectory(mountPoint);
        var dmgPath = Path.Combine(scratch, "probe.dmg");
        string? containerDevice = null;
        var attachedDevices = new List<string>(); // N6: every /dev/diskN this attach produced, not just the container
        try
        {
            await RunAsync("/usr/bin/hdiutil", "create", "-size", "96m", "-fs", "APFS",
                "-volname", "FSRAWCARVE", "-layout", "NONE", dmgPath);

            // Phase 1: mounted, to plant and delete real files through the OS exactly as a suspect would.
            await RunAsync("/usr/bin/hdiutil", "attach", "-nobrowse", "-mountpoint", mountPoint, dmgPath);
            var jpeg = CarveFixtures.Jpeg(160);   // a length NOT a clean multiple of 4096 —
            var png = CarveFixtures.Png(90);      // exactly the class of size the bug missed
            var jpegPath = Path.Combine(mountPoint, "photo.jpg");
            var pngPath = Path.Combine(mountPoint, "image.png");
            await File.WriteAllBytesAsync(jpegPath, jpeg);
            await File.WriteAllBytesAsync(pngPath, png);
            File.Delete(jpegPath);
            File.Delete(pngPath);
            await RunAsync("/bin/sync");
            await RunAsync("/usr/bin/hdiutil", "detach", mountPoint);

            // Phase 2: reattach WITHOUT mounting — the raw character device CarvingModule reads in
            // production, not a file.
            var attachOut = await RunAsync("/usr/bin/hdiutil", "attach", "-nomount", dmgPath);
            var candidates = Regex.Matches(attachOut, @"^(/dev/disk\d+)\s", RegexOptions.Multiline)
                .Select(m => m.Groups[1].Value).Distinct().ToList();
            attachedDevices.AddRange(candidates);
            foreach (var candidate in candidates)
            {
                var info = await RunAsync("/usr/sbin/diskutil", "info", candidate);
                if (info.Contains("APFS Container", StringComparison.Ordinal)) { containerDevice = candidate; break; }
            }
            Assert.False(string.IsNullOrEmpty(containerDevice),
                $"no attached device reported itself as an APFS Container among: {string.Join(", ", candidates)}\n{attachOut}");
            var charDevice = "/dev/r" + Path.GetFileName(containerDevice);

            using var fullOutput = new TempDirectory();
            using var freeOnlyOutput = new TempDirectory();
            var fullHashes = await RunCarveAsync(charDevice, fullOutput.Path, freeSpaceOnly: false);
            var freeOnlyHashes = await RunCarveAsync(charDevice, freeOnlyOutput.Path, freeSpaceOnly: true);

            var jpegHash = Sha256(jpeg);
            var pngHash = Sha256(png);
            Assert.Contains(jpegHash, fullHashes);
            Assert.Contains(pngHash, fullHashes);
            Assert.Contains(jpegHash, freeOnlyHashes);
            Assert.Contains(pngHash, freeOnlyHashes);
        }
        finally
        {
            // N6 follow-up (re-audit 2026-09-29): the phase-1 MOUNTED attach is detached inline (line 55)
            // only on the happy path — an exception thrown between the mount and that inline detach (e.g.
            // File.WriteAllBytesAsync) would otherwise leak the mount past the test. Best-effort, harmless
            // if already detached, and run BEFORE the phase-2 device loop below.
            try { await RunAsync("/usr/bin/hdiutil", "detach", mountPoint, "-force"); }
            catch { /* best-effort — already detached on the happy path */ }

            // N6 (security audit 2026-09-29): detach EVERY /dev/diskN this attach produced, not only the
            // one identified as the container — detaching the container is believed to eject the whole
            // base disk (verified once, on this host), but a leaked sibling device from a failed/partial
            // attach must not survive the test either way. Each is independent and best-effort.
            foreach (var device in attachedDevices)
            {
                try { await RunAsync("/usr/bin/hdiutil", "detach", device, "-force"); }
                catch { /* best-effort — never let cleanup mask the test's own result */ }
            }
            try { Directory.Delete(scratch, recursive: true); } catch { /* best-effort */ }
        }
    }

    private static async Task<HashSet<string>> RunCarveAsync(string devicePath, string outputDir, bool freeSpaceOnly)
    {
        var ctx = new CollectionContext
        {
            TargetPath = devicePath,
            OutputDirectory = outputDir,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
            LabMode = true,
            CarveUnallocatedOptIn = true,
            CarveWholeDisk = !freeSpaceOnly,
        };
        var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);
        return facts.Where(f => f.SubArtifact.StartsWith("Recovered ")).Select(f => f.Fields["sha256"]!).ToHashSet();
    }

    private static string Sha256(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static async Task<string> RunAsync(string exe, params string[] args)
    {
        var psi = new System.Diagnostics.ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = System.Diagnostics.Process.Start(psi)!;
        var stdout = await p.StandardOutput.ReadToEndAsync();
        var stderr = await p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        if (p.ExitCode != 0)
            throw new InvalidOperationException($"{exe} {string.Join(' ', args)} failed (exit {p.ExitCode}): {stderr}");
        return stdout;
    }
}
