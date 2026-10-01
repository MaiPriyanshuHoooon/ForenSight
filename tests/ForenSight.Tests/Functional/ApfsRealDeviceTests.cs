using System.Security.Cryptography;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The whole V5 path against a GENUINE raw character device, in CI-able form (no sudo).
///
/// <see cref="DeviceLengthTests"/> proved the ioctl call is wired correctly against a REGULAR file, and
/// that was not enough: a regular file's ioctl fails with ENOTTY before the kernel ever touches the
/// argument pointer, so it could not (and did not) catch the real bug — darwin-arm64 passes ioctl's
/// variadic argument on the stack, the original DllImport put it in a register, and the kernel's copyout
/// wrote through whatever garbage address happened to be at that stack slot. That only shows up once the
/// ioctl actually SUCCEEDS and the kernel writes a real answer back — which needs a real device.
///
/// <c>hdiutil attach -nomount</c> gives exactly that without sudo: verified on this host, the resulting
/// <c>/dev/rdiskN</c> is owned by the invoking user (<c>crw-r----- user staff</c>), readable, and a real
/// APFS container — block 0 is a genuine NXSB. macOS only; always detaches, even on assertion failure.
/// </summary>
public sealed class ApfsRealDeviceTests
{
    private readonly ITestOutputHelper _out;
    public ApfsRealDeviceTests(ITestOutputHelper output) => _out = output;

    [Fact]
    public async Task Raw_container_device_length_and_allocation_map_match_a_real_attached_apfs_container()
    {
        if (!OperatingSystem.IsMacOS()) return;

        var scratch = Path.Combine(Path.GetTempPath(), "forensight-apfs-realdevice-" + Guid.NewGuid().ToString("N")[..8]);
        var mountPoint = Path.Combine(scratch, "mnt");
        Directory.CreateDirectory(mountPoint);
        var dmgPath = Path.Combine(scratch, "probe.dmg");
        var jpeg = CarveFixtures.Jpeg(160);
        string? containerDevice = null;
        var attachedDevices = new List<string>(); // N6: every /dev/diskN this attach produced, not just the container
        try
        {
            await RunAsync("/usr/bin/hdiutil", "create", "-size", "64m", "-fs", "APFS",
                "-volname", "FSREALDEV", "-layout", "NONE", dmgPath);

            // Mount once to plant a LIVE (non-deleted) carvable file — proves the map EXCLUDES allocated
            // data, not merely that it parses. Fully detached again before the raw-device reads below: a
            // mounted filesystem driver and a raw character device must never touch the same backing
            // store at once.
            await RunAsync("/usr/bin/hdiutil", "attach", "-nobrowse", "-mountpoint", mountPoint, dmgPath);
            await File.WriteAllBytesAsync(Path.Combine(mountPoint, "live.jpg"), jpeg);
            await RunAsync("/bin/sync");
            var plistXml = await RunAsync("/usr/sbin/diskutil", "info", "-plist", mountPoint);
            var plistPath = Path.Combine(scratch, "info.plist");
            await File.WriteAllTextAsync(plistPath, plistXml);
            var freeStr = await RunAsync("/usr/libexec/PlistBuddy", "-c", "Print :APFSContainerFree", plistPath);
            long notAllocated = long.Parse(freeStr.Trim());
            await RunAsync("/usr/bin/hdiutil", "detach", mountPoint);

            // -nomount attaches WITHOUT mounting any filesystem — the raw devices appear (backing store,
            // synthesized APFS container, and its volume slice), owned by the invoking user, and nothing
            // is mounted for a filesystem driver to hold onto. Pick the one diskutil itself calls the
            // container, rather than assuming a line position.
            var attachOut = await RunAsync("/usr/bin/hdiutil", "attach", "-nomount", dmgPath);
            var candidates = Regex.Matches(attachOut, @"^(/dev/disk\d+)\s", RegexOptions.Multiline)
                .Select(m => m.Groups[1].Value).Distinct().ToList();
            attachedDevices.AddRange(candidates);
            string containerInfo = "";
            // diskutil registers a fresh attach (and drops a vanished node) asynchronously: retry "Could not find disk" instead of failing on the race.
            for (var attempt = 0; attempt < 20 && containerDevice is null; attempt++)
            {
                if (attempt > 0) await Task.Delay(500);
                foreach (var candidate in candidates)
                {
                    string info;
                    try { info = await RunAsync("/usr/sbin/diskutil", "info", candidate); }
                    catch (InvalidOperationException) { continue; }
                    if (info.Contains("APFS Container", StringComparison.Ordinal)) { containerDevice = candidate; containerInfo = info; break; }
                }
            }
            Assert.False(string.IsNullOrEmpty(containerDevice),
                $"no attached device reported itself as an APFS Container among: {string.Join(", ", candidates)}\n{attachOut}");

            var charDevice = "/dev/r" + Path.GetFileName(containerDevice);

            // Cross-check target: diskutil's own reported size, independent of this codebase's parser.
            var sizeMatch = Regex.Match(containerInfo, @"Disk Size:\s*.*\((\d+)\s*Bytes\)");
            Assert.True(sizeMatch.Success, $"could not parse a Disk Size from diskutil info:\n{containerInfo}");
            long expectedLength = long.Parse(sizeMatch.Groups[1].Value);

            // Opened exactly as CarvingModule.OpenTargetAsync opens a raw device: a plain FileStream,
            // widened to block-aligned reads by AlignedDeviceStream (a raw character device refuses any
            // unaligned read).
            using var raw = new FileStream(charDevice, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var aligned = AlignedDeviceStream.TryWrap(raw);
            Assert.True(aligned is not null, $"'{charDevice}' would not serve a block-aligned read at offset 0");

            long probed = DeviceLength.Probe(aligned!);
            _out.WriteLine($"Container device: {charDevice}");
            _out.WriteLine($"diskutil Disk Size: {expectedLength:N0} bytes");
            _out.WriteLine($"DeviceLength.Probe: {probed:N0} bytes");
            Assert.Equal(expectedLength, probed);

            var map = AllocationMap.Read(aligned!, probed);
            _out.WriteLine($"AllocationMap.Read: Recognised={map.Recognised}, Reason={map.Reason}");
            Assert.True(map.Recognised, map.Reason);

            long block = map.ClusterBytes > 0 ? map.ClusterBytes : 4096;
            _out.WriteLine($"diskutil Capacity Not Allocated: {notAllocated:N0} bytes; map.TotalBytes: {map.TotalBytes:N0} bytes");
            Assert.True(Math.Abs(map.TotalBytes - notAllocated) <= block,
                $"map.TotalBytes={map.TotalBytes} vs diskutil Capacity Not Allocated={notAllocated} (block={block})");

            using var fullOutput = new TempDirectory();
            using var freeOnlyOutput = new TempDirectory();
            var fullHashes = await RunCarveAsync(charDevice, fullOutput.Path, freeSpaceOnly: false);
            var freeOnlyHashes = await RunCarveAsync(charDevice, freeOnlyOutput.Path, freeSpaceOnly: true);
            var jpegHash = Convert.ToHexString(SHA256.HashData(jpeg)).ToLowerInvariant();
            Assert.Contains(jpegHash, fullHashes); // still-live data IS on disk — the full surface pass sees it
            Assert.DoesNotContain(jpegHash, freeOnlyHashes); // but it is ALLOCATED, so free-only must skip it
        }
        finally
        {
            // N6 follow-up (re-audit 2026-09-29): the phase-1 MOUNTED attach is detached inline (line 59)
            // only on the happy path — an exception thrown between the mount and that inline detach (e.g.
            // File.WriteAllBytesAsync, PlistBuddy) would otherwise leak the mount past the test.
            // Best-effort, harmless if already detached, and run BEFORE the phase-2 device loop below.
            try { await RunAsync("/usr/bin/hdiutil", "detach", mountPoint, "-force"); }
            catch { /* best-effort — already detached on the happy path */ }

            // Detaching the container is believed to tear down the whole attach (backing store + container
            // + volume slice) — verified once, on this host — but N6 (security audit 2026-09-29) is to
            // detach EVERY /dev/diskN this attach produced regardless, so a leaked sibling from a
            // failed/partial attach can never outlive the test. Each is independent and best-effort.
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
