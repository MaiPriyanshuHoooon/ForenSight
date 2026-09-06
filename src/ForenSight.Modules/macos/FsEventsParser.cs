using System.Buffers.Binary;
using System.Text;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// Hand-rolled parser for a decompressed <c>/.fseventsd/&lt;hex&gt;</c> stream — Gateway #15
/// phase-2b (docs/gateways/filesystem-system-artifacts.md §1.2 row "FSEvents"). Per §6.3's
/// "hand-roll where the format is simple, bounded, and well-documented" carve-out (no library —
/// managed or otherwise — is mirrored in the offline NuGet cache, and none would apply here
/// anyway: this isn't a NuGet-shaped ecosystem gap, the reference implementations are all
/// Python/Rust DFIR tools). Comparable in complexity/boundedness to <c>$UsnJrnl</c> (hand-rolled
/// in phase-1c) — NOT comparable to EVTX's binary-XML complexity, which stays deferred.
///
/// Layout verified against the libyal <c>dtformats</c> project's "MacOS File System Events Disk
/// Log Stream format" specification (the canonical public documentation for this format, also
/// the basis for plaso's <c>fseventsd.py</c> parser) plus cross-reference against the
/// long-maintained open-source FSEventsParser (dlcowen/mac4n6/nicoleibrahim) and mac_apt tools:
///
/// A decompressed stream is a SEQUENCE of pages. Each page:
///   Offset 0, 4 bytes: signature — ASCII "1SLD" (DLS1, macOS 10.5–10.12), "2SLD" (DLS2,
///                      10.13+) or "3SLD" (DLS3, macOS 13 Ventura+ — confirmed 2026-09-06 by a
///                      root probe of three real <c>/System/Volumes/Data/.fseventsd/*</c> files
///                      on a real Apple Silicon host; see docs/PLAN-SYSTEM-NOISE-FILTERING.md
///                      §10.1). Anything else is FAIL CLOSED — an unrecognized/future page
///                      format is not guessed at, same discipline <c>ShimcacheParser</c> already
///                      applies to an unrecognized AppCompatCache header.
///   Offset 4, 4 bytes: unknown/padding — not interpreted.
///   Offset 8, 4 bytes: page size (uint32 LE) — total bytes of THIS page, header included.
/// Followed by records packed back-to-back until the page's declared size is exhausted:
///   - path: UTF-8, null-terminated, variable length.
///   - event id ("wd"): uint64 LE (8 bytes).
///   - event flags: uint32 LE (4 bytes).
///   - node id: uint64 LE (8 bytes) — DLS2 and DLS3 only, not present in DLS1 records.
///   - 4 reserved bytes — DLS3 only. Read zero on all three sampled records; skipped, never
///     validated as zero (a non-zero reserved byte is not a reason to reject the record — see
///     §10.1's "flag, don't fix" list).
///
/// Event-flag names below are decoded on a BEST-EFFORT basis (§0's "no scoring" — this is
/// classification of the raw bits, not a severity judgment). The five data-bearing low flags
/// plus the four high "context" flags are the ones the libyal spec documents explicitly; the
/// remaining mid-range bits are cross-referenced across multiple independently-maintained
/// open-source parsers (dlcowen/mac4n6 FSEventsParser, mac_apt) rather than a single vendor
/// spec — the same "documented heuristic, not a verified bitfield" posture
/// <c>ShimcacheParser.Entry.ExecutedHeuristic</c> already discloses. The raw hex value is ALWAYS
/// preserved on the fact regardless of how many bits get a friendly name, so no information is
/// lost even where a name is uncertain.
///
/// Pure function, no I/O — unit-testable against synthetic/crafted byte arrays without a real
/// macOS host (see MacArtifactsLabTests), mirroring UsnJrnlCollector's parser/I-O split.
/// </summary>
internal static class FsEventsParser
{
    private static ReadOnlySpan<byte> MagicDls1 => "1SLD"u8;
    private static ReadOnlySpan<byte> MagicDls2 => "2SLD"u8;
    private static ReadOnlySpan<byte> MagicDls3 => "3SLD"u8;

    private const int PageHeaderSize = 12;
    private const int TrailerSizeV1 = 12; // event id (8) + flags (4)
    private const int TrailerSizeV2 = 20; // + node id (8)
    private const int TrailerSizeV3 = 24; // V2's 20 + 4 reserved bytes (read zero, never validated)

    // Defensive cap on records decoded from ONE stream — mirrors UsnJrnlCollector.MaxRecords'
    // "bounded regardless of any attacker-controlled length field" discipline. FSEvents records
    // run far denser per byte than USN records (a bare path + 12/20 bytes vs. a full USN header),
    // so the cap is set higher.
    internal const int MaxRecords = 2_000_000;

    internal enum DlsVersion { V1 = 1, V2 = 2, V3 = 3 }

    /// <summary>One decoded FSEvents record. <see cref="NodeId"/> is null for DLS1 (v1) — the
    /// field simply does not exist in that record layout, not a parse failure.</summary>
    internal sealed record FsEventRecord(string Path, ulong EventId, uint EventFlags, ulong? NodeId, DlsVersion Version);

    /// <summary>Best-effort decoded event-flag bits. See class doc for the confidence tiering.</summary>
    [Flags]
    internal enum FsEventFlag : uint
    {
        Created = 0x00000001,
        Removed = 0x00000002,
        InodeMetadataModified = 0x00000004,
        Renamed = 0x00000008,
        Modified = 0x00000010,
        Exchanged = 0x00000020,
        FinderInfoModified = 0x00000040,
        FolderCreated = 0x00000080,
        PermissionChanged = 0x00000100,
        ExtendedAttrModified = 0x00000200,
        ExtendedAttrRemoved = 0x00000400,
        DocumentRevisioning = 0x00000800,
        ItemCloned = 0x00001000,
        IsDirectory = 0x01000000,
        Mount = 0x02000000,
        Unmount = 0x04000000,
        EndOfTransaction = 0x20000000,
    }

    /// <summary>
    /// Walk a decompressed FSEvents stream end-to-end, emitting every record found across every
    /// page. Fail-closed at both granularities: an unrecognized page signature or an
    /// impossible/hostile declared page size stops the walk (<paramref name="truncated"/> = true)
    /// WITHOUT discarding records already parsed from earlier pages; a corrupt/truncated record
    /// within an otherwise-valid page stops just that page the same way, and the walk continues
    /// to the NEXT page. Always terminates — every branch strictly advances the cursor or breaks.
    /// </summary>
    internal static IReadOnlyList<FsEventRecord> Parse(byte[] buffer, out int skippedPagesOrRecords, out bool truncated)
    {
        var results = new List<FsEventRecord>();
        skippedPagesOrRecords = 0;
        truncated = false;
        int pos = 0;
        var all = buffer.AsSpan();

        while (pos + PageHeaderSize <= buffer.Length && results.Count < MaxRecords)
        {
            var magic = all.Slice(pos, 4);
            DlsVersion? version = magic.SequenceEqual(MagicDls1) ? DlsVersion.V1
                : magic.SequenceEqual(MagicDls2) ? DlsVersion.V2
                : magic.SequenceEqual(MagicDls3) ? DlsVersion.V3
                : null;
            if (version is null)
            {
                // Unrecognized page magic (garbage, a future DLS3+ format, or plain corruption):
                // we have no trustworthy page-size to resync past, so stop here rather than guess
                // — same FAIL CLOSED posture as an unrecognized ShimcacheParser/UsnJrnl signature.
                // Everything decoded from prior pages is kept.
                truncated = true;
                break;
            }

            uint declaredPageSize = BinaryPrimitives.ReadUInt32LittleEndian(all.Slice(pos + 8, 4));
            if (declaredPageSize < PageHeaderSize)
            {
                // A page can never be smaller than its own header — hostile/corrupt declared
                // size. Refuse rather than read past or wrap around; stop the whole walk (no
                // trustworthy offset to resync at) but keep prior pages' results.
                truncated = true;
                break;
            }

            long declaredEnd = (long)pos + declaredPageSize;
            int pageEnd = declaredEnd > buffer.Length ? buffer.Length : (int)declaredEnd;
            if (declaredEnd > buffer.Length)
                truncated = true; // final page's declared size runs past what we actually have

            int cursor = pos + PageHeaderSize;
            int trailerSize = version switch
            {
                DlsVersion.V2 => TrailerSizeV2,
                DlsVersion.V3 => TrailerSizeV3,
                _ => TrailerSizeV1,
            };

            while (cursor < pageEnd && results.Count < MaxRecords)
            {
                var remaining = all[cursor..pageEnd];

                // Trailing zero padding at the end of a page is normal, not a corrupt record.
                if (remaining.IndexOfAnyExcept((byte)0) < 0)
                {
                    cursor = pageEnd;
                    break;
                }

                int nullIdx = remaining.IndexOf((byte)0);
                if (nullIdx < 0)
                {
                    // No path terminator before the page boundary — corrupt/truncated trailing
                    // record. Isolate: stop THIS page only, records already parsed (this page and
                    // earlier) are kept, and the walk resumes at the NEXT page.
                    skippedPagesOrRecords++;
                    break;
                }

                int pathStart = cursor;
                int pathLen = nullIdx;
                int trailerStart = pathStart + pathLen + 1;
                if (trailerStart + trailerSize > pageEnd)
                {
                    skippedPagesOrRecords++;
                    break; // declared/available space can't hold a full trailer — isolate, stop this page
                }

                string path = Encoding.UTF8.GetString(buffer, pathStart, pathLen);
                ulong eventId = BinaryPrimitives.ReadUInt64LittleEndian(all.Slice(trailerStart, 8));
                uint flags = BinaryPrimitives.ReadUInt32LittleEndian(all.Slice(trailerStart + 8, 4));
                ulong? nodeId = null;
                if (version == DlsVersion.V2 || version == DlsVersion.V3)
                    nodeId = BinaryPrimitives.ReadUInt64LittleEndian(all.Slice(trailerStart + 12, 8));
                // V3's trailing 4 reserved bytes are covered by trailerSize/recordEnd below —
                // skipped, never read or validated (see class doc).
                int recordEnd = trailerStart + trailerSize;

                results.Add(new FsEventRecord(path, eventId, flags, nodeId, version.Value));
                cursor = recordEnd;
            }

            pos = pageEnd;
        }

        return results;
    }

    /// <summary>Best-effort comma-joined flag names for the bits set in <paramref name="flags"/>.
    /// Unrecognized bits are rendered as <c>unknown_0x...</c> rather than silently dropped — the
    /// raw hex on the fact is authoritative either way (see class doc).</summary>
    // O5: delegates to the shared generic decoder (ForenSight.Modules.Common.FlagsDecoder) —
    // previously a hand-copied implementation that had also drifted from UsnJrnlCollector's own
    // inline flag-decode LINQ (which lacked this class's "unknown remaining bits" disclosure).
    internal static string DecodeFlags(uint flags) => FlagsDecoder.Decode<FsEventFlag>(flags);
}
