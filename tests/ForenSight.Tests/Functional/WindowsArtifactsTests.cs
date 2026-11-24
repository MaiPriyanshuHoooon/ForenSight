using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 phase-1a (docs/decisions/filesystem-system-artifacts.md §6.5): Windows Live Artifacts
/// — Prefetch/Amcache/Shimcache/USBSTOR/MountedDevices/Run-keys. Prefetch and hive parsing are
/// delegated to Eric Zimmerman's vetted libraries (§6.3), so the money path to test directly is the
/// ONE hand-rolled parser this suite ships: <see cref="ShimcacheParser"/>, against synthetic/crafted
/// AppCompatCache blobs (never real case data) — including the garbage-signature fail-closed case
/// and a truncated/malformed entry that must degrade, not throw. Plus the module's runtime-OS gate,
/// which needs no real Windows host either.
/// </summary>
// On Windows these build the real volume's full $MFT index; run in parallel on a multi-million-file
// CI disk they starve each other past the hang detector. One at a time, still on the real volume.
[Collection("RealWindowsVolume")]
public sealed class WindowsArtifactsTests
{
    private static byte[] BuildBlob(uint header, int entriesOffset, params byte[][] entries)
    {
        var body = entries.SelectMany(e => e).ToArray();
        var buf = new byte[Math.Max(entriesOffset, 4) + body.Length];
        BitConverter.GetBytes(header).CopyTo(buf, 0);
        body.CopyTo(buf, entriesOffset);
        return buf;
    }

    private static byte[] BuildEntry(string path, DateTime lastModifiedUtc, bool executedFlag)
    {
        var pathBytes = Encoding.Unicode.GetBytes(path);
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write(Encoding.ASCII.GetBytes("10ts"));      // signature
        w.Write(0xAAAAAAAA);                           // "Unknown" — unused
        w.Write(0xBBBBBBBB);                           // "cache entry data size" — read but unused
        w.Write((ushort)pathBytes.Length);              // path length
        w.Write(pathBytes);                             // UTF-16LE path
        w.Write(lastModifiedUtc.ToFileTimeUtc());        // last-modified FILETIME
        var data = new byte[8];                          // opaque trailing data blob
        BitConverter.GetBytes(executedFlag ? 1 : 0).CopyTo(data, data.Length - 4); // last 4 bytes = heuristic
        w.Write(data.Length);
        w.Write(data);
        return ms.ToArray();
    }

    [Fact]
    public void Parses_windows10_pre1809_entry()
    {
        var modified = new DateTime(2024, 3, 4, 5, 6, 7, DateTimeKind.Utc);
        var entry = BuildEntry(@"C:\Windows\System32\cmd.exe", modified, executedFlag: true);
        var blob = BuildBlob(header: 0x30, entriesOffset: 0x30, entry);

        var entries = ShimcacheParser.Parse(blob);

        Assert.NotNull(entries);
        var e = Assert.Single(entries!);
        Assert.Equal(@"C:\Windows\System32\cmd.exe", e.Path);
        Assert.Equal(modified, e.LastModifiedUtc!.Value.UtcDateTime);
        Assert.True(e.ExecutedHeuristic);
    }

    [Fact]
    public void Parses_windows10_1809plus_header_and_strips_nt_path_prefix()
    {
        var modified = new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var entry = BuildEntry(@"\??\C:\Tools\evil.exe", modified, executedFlag: false);
        var blob = BuildBlob(header: 0x34, entriesOffset: 0x34, entry);

        var entries = ShimcacheParser.Parse(blob);

        Assert.NotNull(entries);
        var e = Assert.Single(entries!);
        Assert.Equal(@"C:\Tools\evil.exe", e.Path); // \??\ prefix stripped
        Assert.False(e.ExecutedHeuristic);
    }

    [Fact]
    public void Parses_multiple_entries_in_order()
    {
        var t = new DateTime(2023, 6, 1, 0, 0, 0, DateTimeKind.Utc);
        var e1 = BuildEntry(@"C:\a.exe", t, true);
        var e2 = BuildEntry(@"C:\b.exe", t, false);
        var blob = BuildBlob(header: 0x30, entriesOffset: 0x30, e1, e2);

        var entries = ShimcacheParser.Parse(blob);

        Assert.NotNull(entries);
        Assert.Equal(2, entries!.Count);
        Assert.Equal(@"C:\a.exe", entries[0].Path);
        Assert.Equal(@"C:\b.exe", entries[1].Path);
    }

    [Theory]
    [InlineData(0xDEADBEEFu)]   // Windows XP
    [InlineData(0xbadc0ffeu)]   // Vista/2003/2008
    [InlineData(0xBADC0FEEu)]   // Windows 7
    [InlineData(0x12345678u)]   // wholly unrecognized garbage
    public void Fails_closed_on_unrecognized_signature(uint garbageHeader)
    {
        var blob = BuildBlob(header: garbageHeader, entriesOffset: 0x30);
        Assert.Null(ShimcacheParser.Parse(blob));
    }

    [Fact]
    public void Empty_blob_fails_closed_without_throwing() =>
        Assert.Null(ShimcacheParser.Parse(Array.Empty<byte>()));

    [Fact]
    public void Truncated_entry_stops_cleanly_without_throwing_and_keeps_prior_valid_entries()
    {
        var t = new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var good = BuildEntry(@"C:\good.exe", t, true);

        // A second entry that claims a path length far beyond the buffer — the classic
        // attacker-controlled-length attack this parser must bounds-check BEFORE allocating/
        // decoding a string, not after.
        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write(Encoding.ASCII.GetBytes("10ts"));
        w.Write(0);           // unknown
        w.Write(0);           // cache entry data size
        w.Write((ushort)60000); // path length claims 60,000 bytes — buffer will not have that much
        var truncated = ms.ToArray();

        var blob = BuildBlob(header: 0x30, entriesOffset: 0x30, good, truncated);

        var entries = ShimcacheParser.Parse(blob); // must not throw

        Assert.NotNull(entries);
        var e = Assert.Single(entries!);
        Assert.Equal(@"C:\good.exe", e.Path);
    }

    [Fact]
    public void Hostile_dataSize_near_int_maxvalue_is_rejected_without_throwing_and_keeps_prior_valid_entries()
    {
        // B5 regression: `dataSize` is a signed int32 read straight off the blob. The naive check
        // `cursor + dataSize > blob.Length` can be defeated by a dataSize near int.MaxValue (the sum
        // wraps to a negative int, so the `>` comparison is false and the guard never fires) — the
        // parser used to then call `blob.AsSpan(cursor + dataSize - 4)` and throw
        // ArgumentOutOfRangeException, discarding the whole Shimcache tier. Must now fail closed:
        // reject this ONE hostile entry and keep whatever was already parsed before it.
        var t = new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var good = BuildEntry(@"C:\good.exe", t, true);

        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write(Encoding.ASCII.GetBytes("10ts"));
        w.Write(0);            // "Unknown" — unused
        w.Write(0);            // "cache entry data size" — unused
        w.Write((ushort)0);    // path length = 0 (empty path — still a structurally valid entry)
        w.Write(0L);           // last-modified FILETIME = 0 (never set)
        w.Write(int.MaxValue); // dataSize — hostile, near int.MaxValue
        var hostile = ms.ToArray();

        var blob = BuildBlob(header: 0x30, entriesOffset: 0x30, good, hostile);

        var entries = ShimcacheParser.Parse(blob); // must not throw

        Assert.NotNull(entries);
        var e = Assert.Single(entries!);
        Assert.Equal(@"C:\good.exe", e.Path);
    }

    [Fact]
    public void Garbage_signature_mid_stream_ends_parse_without_error()
    {
        var t = new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var good = BuildEntry(@"C:\good.exe", t, true);
        // Trailing padding/unused space that does not start with "10ts" — the parser must stop
        // here cleanly (this is the normal end-of-data case, not a hostile-input case).
        var padding = new byte[32];
        var blob = BuildBlob(header: 0x30, entriesOffset: 0x30, good, padding);

        var entries = ShimcacheParser.Parse(blob);

        Assert.NotNull(entries);
        Assert.Single(entries!);
    }

    // ---- Runtime OS gate (needs no real Windows host) --------------------------------------------

    [Fact]
    public async Task Module_returns_empty_on_non_windows_host()
    {
        var module = new WindowsArtifactsModule();
        var ctx = new CollectionContext
        {
            TargetPath = "/tmp",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
        };

        var facts = await module.CollectAsync(ctx, CancellationToken.None);

        Assert.Empty(facts);
    }

    [Fact]
    public void Module_supports_only_windows()
    {
        var module = new WindowsArtifactsModule();
        Assert.Single(module.SupportedOs, HostOs.Windows);
    }

    // ---- S2 regression: WindowsHiveAccess.IsCrossVolumeFallback (M1 disclosure false-positive) -----
    // Security-audit finding S2: the OLD check compared Path.GetPathRoot(path) against
    // Path.GetPathRoot(context.TargetPath) via raw string equality, which had a real FALSE POSITIVE
    // on `--target C:` (the CLAUDE.md canonical live-triage invocation): GetPathRoot("C:") returns
    // "C:" (no trailing separator) while GetPathRoot(@"C:\Windows\...") returns @"C:\" — those compare
    // unequal despite being the same drive, so every fallback read on a routine boot-volume scan fired
    // the "this is NOT the target's data" disclosure about data that genuinely IS the target's. Fixed
    // by comparing drive LETTERS (WindowsHiveAccess.DriveLetterOf) instead of GetPathRoot's string form.

    [Fact]
    public void IsCrossVolumeFallback_is_false_for_same_drive_target_without_trailing_separator()
    {
        // `--target C:` — the exact false-positive regression case.
        Assert.False(WindowsHiveAccess.IsCrossVolumeFallback(@"C:\Windows\Prefetch\x.pf", "C:"));
    }

    [Fact]
    public void IsCrossVolumeFallback_is_false_for_same_drive_target_with_trailing_separator()
    {
        // `--target C:\` — same drive, the other common spelling.
        Assert.False(WindowsHiveAccess.IsCrossVolumeFallback(@"C:\Windows\Prefetch\x.pf", @"C:\"));
    }

    [Fact]
    public void IsCrossVolumeFallback_is_true_for_a_genuinely_different_drive()
    {
        Assert.True(WindowsHiveAccess.IsCrossVolumeFallback(@"C:\Windows\Prefetch\x.pf", @"D:\mnt\evidence"));
    }

    [Fact]
    public void IsCrossVolumeFallback_is_false_when_either_side_has_no_recognizable_drive_letter()
    {
        // Can't tell (UNC path, relative path, non-Windows test-host path) — must NOT claim a
        // cross-volume read either way; the pre-fix code also stayed silent in this case.
        Assert.False(WindowsHiveAccess.IsCrossVolumeFallback(@"\\server\share\x.pf", "C:"));
        Assert.False(WindowsHiveAccess.IsCrossVolumeFallback(@"C:\Windows\Prefetch\x.pf", "/tmp"));
    }

    // ---- S1 regression: WindowsHiveAccess.IsTargetHostBootVolume (host-rooted enumeration gate) ----
    // Security-audit finding S1: Prefetch/LNK+JumpLists/Scheduled-Tasks/Run-keys enumerate directory
    // LISTINGS built from the HOST's own special folders, never context.TargetPath, with no
    // disclosure. IsTargetHostBootVolume backs DiscloseHostRootedEnumeration's "is this actually a
    // live boot-volume scan" gate — only then does host-rooted enumeration legitimately match the
    // target, so only then should the disclosure stay silent.

    [Fact]
    public void IsTargetHostBootVolume_true_when_target_and_boot_drive_match()
    {
        Assert.True(WindowsHiveAccess.IsTargetHostBootVolume("C:", @"C:\Windows"));
        Assert.True(WindowsHiveAccess.IsTargetHostBootVolume(@"C:\", @"C:\Windows"));
    }

    [Fact]
    public void IsTargetHostBootVolume_false_when_target_is_a_different_drive()
    {
        // The concrete S1 scenario: an examiner elevated on C: scanning a mounted evidence volume D:.
        Assert.False(WindowsHiveAccess.IsTargetHostBootVolume(@"D:\mnt\evidence", @"C:\Windows"));
    }

    [Fact]
    public void IsTargetHostBootVolume_false_when_either_side_has_no_recognizable_drive_letter()
    {
        Assert.False(WindowsHiveAccess.IsTargetHostBootVolume("/tmp", @"C:\Windows"));
        Assert.False(WindowsHiveAccess.IsTargetHostBootVolume("C:", null));
    }

    // VM P1.10: a whole separate volume mounted as a DIRECTORY ('mountvol C:\evidence-mnt\ ...') is
    // the normal way an examiner attaches seized media without burning a drive letter, and the pure
    // string comparison reads it as the C: volume. That is why it is now only the FALLBACK: on the
    // real host the OS is asked which volume holds the path. Pinning the blind spot here so nobody
    // "simplifies" the volume lookup back out.
    [Fact]
    public void DriveLettersMatch_cannot_see_a_volume_mounted_as_a_directory()
    {
        Assert.True(WindowsHiveAccess.DriveLettersMatch(@"C:\evidence-mnt", @"C:\Windows"));
        Assert.False(WindowsHiveAccess.DriveLettersMatch(@"D:\mnt\evidence", @"C:\Windows"));
    }

    // Real-host tripwire (CLAUDE.md's verification gate): the volume lookup must actually resolve on
    // a live Windows machine. If the interop silently returns null everywhere, IsTargetHostBootVolume
    // quietly degrades back to the drive-letter comparison this fix exists to replace — and nothing
    // else would fail.
    [Fact]
    public void WindowsVolumeIdentity_resolves_a_real_volume_on_a_real_windows_host()
    {
        if (!OperatingSystem.IsWindows())
            return; // nothing to assert off-Windows; the fallback path is covered above

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var volume = WindowsVolumeIdentity.TryGetVolumeGuidPath(windows);

        Assert.False(string.IsNullOrEmpty(volume), $"could not resolve the volume holding '{windows}'");
        Assert.StartsWith(@"\\?\Volume{", volume, StringComparison.OrdinalIgnoreCase);
        Assert.True(WindowsVolumeIdentity.OnSameVolume(windows, Path.GetPathRoot(windows)));

        // A relative or drive-relative path must NOT be answered: GetVolumePathNameW would resolve it
        // against this process's current directory and report the tool's own volume as the evidence's.
        Assert.Null(WindowsVolumeIdentity.TryGetVolumeGuidPath("/tmp"));
        Assert.Null(WindowsVolumeIdentity.TryGetVolumeGuidPath("C:"));
    }

    [Fact]
    public void DiscloseHostRootedEnumeration_runs_end_to_end_without_throwing_on_any_host_os()
    {
        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = NonBootTarget(),
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.Windows,
        };

        // The pure gate (IsTargetHostBootVolume) is proven directly above; this exercises the public entry point end-to-end and must record exactly one disclosure without throwing.
        // Off Windows SpecialFolder.Windows is empty so no boot drive resolves and it discloses defensively; on Windows a non-boot target letter creates the real host/target mismatch the disclosure exists for.
        WindowsHiveAccess.DiscloseHostRootedEnumeration("windows.artifacts", ctx, "Prefetch", @"C:\Windows\Prefetch");
        Assert.Single(footprint.Snapshot());
    }

    // A drive letter that is never the host boot volume, so the host/target comparison is a guaranteed mismatch on a real Windows host.
    internal static string NonBootTarget() =>
        Environment.GetFolderPath(Environment.SpecialFolder.Windows).StartsWith("Z", StringComparison.OrdinalIgnoreCase) ? "Y:" : "Z:";
}
