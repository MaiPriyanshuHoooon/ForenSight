using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// The Gateway #4 "sibling never touched" precedent (see e.g.
/// <c>KeywordHashCliIntegrityTests.Hashset_mode_never_opens_the_size_mismatched_sibling_zero_atime_mtime_ctime_mutation</c>),
/// applied to <see cref="BinaryIntegrityScan"/> — the Live IoC Binary Integrity Mapping surface
/// (docs/decisions/live-ioc.md §0.2). That surface reads a BOUNDED candidate set (process images +
/// persistence targets — §4 Option C "never a disk walk"), so the equivalent forensic-integrity
/// claim here isn't "size-prefiltered out" but "not in the candidate list at all": a file sitting
/// right next to a real candidate, in the exact same directory, that this run never named as a
/// candidate must never be opened — no header read, no MD5/SHA256 promoted read, and critically
/// no atime/mtime/ctime mutation. In-process (not an out-of-process CLI run) because the
/// candidate set here comes from live process/persistence state, not a --target walk this fixture
/// could seed deterministically — <see cref="BinaryIntegrityScan.Scan"/> is called directly with a
/// hand-picked candidate list, which is exactly the collector-internal contract under test.
/// </summary>
public sealed class BinaryIntegrityScanSiblingTests
{
    [Fact]
    public void Scan_never_opens_a_non_candidate_sibling_file_in_the_same_directory_zero_timestamp_mutation()
    {
        using var dir = new TempDirectory();

        var candidatePath = Path.Combine(dir.Path, "candidate-binary");
        File.WriteAllBytes(candidatePath, new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F', 1, 1, 1, 0, 0, 0 });

        var siblingPath = Path.Combine(dir.Path, "sibling-not-a-candidate");
        File.WriteAllBytes(siblingPath, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 1, 2, 3, 4 }); // looks like a PE — irrelevant, never opened

        // Let mtime/ctime settle clear of the write above before capturing the "before" stat —
        // same discipline as the CLI-integrity fixtures' 1.1s settle delay.
        Thread.Sleep(1100);
        var siblingBefore = FileStat.Capture(siblingPath);

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/unused",
            OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = "/unused",
        };

        // ONLY the candidate is named — the sibling sits in the same directory but is never
        // passed in, exactly like a live process/persistence-target enumeration would never
        // surface an unrelated file it didn't itself discover.
        var facts = BinaryIntegrityScan.Scan("crossplatform.liveioc", new[] { candidatePath }, ctx);

        var siblingAfter = FileStat.Capture(siblingPath);

        // Sanity: the scan actually ran and produced a real fact for the candidate — proves the
        // assertions below aren't vacuously true because nothing happened.
        Assert.Contains(facts, f => f.Fields["path"] == candidatePath && f.Fields["header_signature"] == "ELF");

        Assert.Equal(siblingBefore.SizeBytes, siblingAfter.SizeBytes);
        Assert.Equal(siblingBefore.AtimeEpoch, siblingAfter.AtimeEpoch);
        Assert.Equal(siblingBefore.MtimeEpoch, siblingAfter.MtimeEpoch);
        Assert.Equal(siblingBefore.CtimeEpoch, siblingAfter.CtimeEpoch);

        // No fact and no footprint mention of the sibling path anywhere — the candidate set is
        // the ONLY thing the scan ever names.
        Assert.DoesNotContain(facts, f => f.Fields.GetValueOrDefault("path") == siblingPath);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains(siblingPath));
    }
}
