using System.Buffers.Binary;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Hand-rolled parser for the Volume Shadow Copy (VSS) CATALOG file — Gateway #15 amendment W6
/// (docs/decisions/filesystem-system-artifacts-vss-amendment.md §7.2), Option B: enumeration only, no
/// content recovery. Written from the PUBLISHED format specification (libyal/dtformats' "Volume Shadow
/// Snapshot (VSS) format" document, cross-referenced against CCL Forensics' published analysis of the
/// same structure) — never against libvshadow's own LGPL/GPL source, which this suite does not link or
/// copy (same posture as every other hand-rolled parser here: $UsnJrnl from ntifs.h, FSEvents, Shimcache).
///
/// Pure function, no I/O — unit-testable against synthetic/crafted byte arrays without a real Windows
/// host, mirroring <see cref="ShimcacheParser"/>'s and <see cref="UsnJrnlCollector"/>'s identical
/// fail-closed, bounds-checked, per-entry-isolated discipline (§4.3).
/// </summary>
internal static class VssCatalogParser
{
    /// <summary>
    /// The VSS on-disk identifier GUID — the SAME value both names the catalog file itself
    /// (<c>System Volume Information\{3808876b-c176-4e48-b7ae-04046e6cc752}</c>, confirmed on a real
    /// Windows VM host 2026-09-07) and appears as the first 16 bytes of every VSS catalog block header.
    /// A block whose first 16 bytes do not equal this GUID is not a VSS catalog block at all — the
    /// strongest self-check this parser has, checked BEFORE anything else is trusted (§Q "byte layout").
    /// </summary>
    internal static readonly Guid IdentifierGuid = Guid.Parse("3808876b-c176-4e48-b7ae-04046e6cc752");

    // BYTE-LAYOUT CONFIDENCE NOTE — read before touching these constants. The OUTER shape (block size
    // 0x4000, identifier GUID at block offset 0) is corroborated by the confirmed real-host catalog
    // size: 65,536 bytes = exactly 4 * 16,384, a strong self-consistency signal, and is documented
    // consistently across the public reverse-engineering literature for this format. The INNER
    // per-entry field offsets below (store id / shadow-copy-set id / volume size / creation FILETIME)
    // are this parser's best-effort reconstruction from that same published documentation and have NOT
    // been confirmed against real catalog bytes — that is the amendment's §7.5 real-host step, owned by
    // the orchestrator, not this build. Every entry this parser accepts must ALSO pass a plausibility
    // check (a real-looking FILETIME, a non-empty identifier) before being trusted, and any
    // header/entry-shape mismatch fails closed with a diagnostic hex dump rather than fabricating a
    // result — see <see cref="VssEnumerationCollector"/> for how that dump reaches the report.
    private const int BlockSize = 0x4000; // 16,384 bytes
    private const int BlockHeaderSize = 0x20; // identifier GUID (16) + version/record-type/offset fields (16), not individually decoded — only the GUID is load-bearing here
    private const int EntrySize = 0x80; // 128 bytes, fixed regardless of entry type — a bad entry can never desync the walk

    private const int EntryTypeOffset = 0x00;       // 8 bytes — 0 means "unused slot", never treated as corrupt
    private const int EntryStoreIdOffset = 0x10;    // 16 bytes — GUID, the per-shadow-copy store identifier
    private const int EntrySetIdOffset = 0x20;      // 16 bytes — GUID, mapped to the §7.3 shadow_copy_set_id field
    private const int EntryVolumeSizeOffset = 0x30; // 8 bytes — uint64, originating volume size in bytes
    private const int EntryCreatedOffset = 0x38;    // 8 bytes — FILETIME (int64), the snapshot's creation time

    // Generous defensive cap, NOT driven by any attacker-controlled count field in the buffer (same
    // discipline as ShimcacheParser.MaxEntries) — the confirmed real-host catalog (4 blocks) holds at
    // most ~508 possible entry slots, so this is far above anything a genuine catalog would ever need.
    private const int MaxEntries = 10_000;
    private const int DiagnosticDumpBytes = 128;

    internal enum VssCatalogStatus
    {
        /// <summary>Catalog format recognized. <see cref="VssCatalogParseResult.Entries"/> may still be
        /// empty — a genuinely clean parse that found no shadow-copy entries at all (every slot was the
        /// explicit "unused" marker).</summary>
        Parsed,

        /// <summary>Header/GUID unrecognized, the buffer was too small to hold even one catalog block,
        /// or every non-empty-looking entry slot failed its plausibility check (this parser's assumed
        /// entry-field offsets are probably wrong). Zero entries, never fabricated — never confused with
        /// a genuine "zero shadow copies exist" result.</summary>
        Unrecognized,
    }

    /// <summary>One decoded catalog entry — §7.3's five report fields minus the two the COLLECTOR
    /// derives (originating_volume from which volume's catalog was read, age_at_scan_time computed at
    /// read time), plus <see cref="StoreId"/> kept for internal defense-in-depth only (not a report
    /// column per §7.3 — the store GUID also names the on-disk store file, useful for a future
    /// content-recovery round, but out of scope for this one).</summary>
    internal sealed record VssCatalogEntry(Guid ShadowCopySetId, Guid StoreId, DateTimeOffset CreatedUtc, ulong VolumeSizeBytes);

    /// <summary><paramref name="DiagnosticHexDump"/> is set ONLY on <see cref="VssCatalogStatus.Unrecognized"/>
    /// — never on the success path, never as a fact field, and it is catalog HEADER/STRUCTURE bytes
    /// (offset 0 forward), not file content. This is how a wrong offset guess gets corrected from a real
    /// host rather than failing silently.</summary>
    internal sealed record VssCatalogParseResult(
        VssCatalogStatus Status, IReadOnlyList<VssCatalogEntry> Entries, int CorruptEntriesSkipped,
        string Reason, string? DiagnosticHexDump);

    public static VssCatalogParseResult Parse(byte[] catalog)
    {
        if (catalog.Length < BlockSize)
            return Unrecognized(catalog,
                $"the catalogue is {catalog.Length:N0} byte(s), under one {BlockSize:N0}-byte catalogue block — truncated, or not a VSS catalogue at all");

        if (ReadGuid(catalog, 0) != IdentifierGuid)
            return Unrecognized(catalog,
                "the first 16 bytes of block 0 do not match the VSS identifier GUID — this file is not a " +
                "recognizable VSS catalogue, or this parser's assumed block layout is wrong");

        var entries = new List<VssCatalogEntry>();
        var corrupt = 0;
        var blockCount = catalog.Length / BlockSize; // whole blocks only — a truncated trailing partial block is simply not read, never guessed at

        for (var b = 0; b < blockCount && entries.Count < MaxEntries; b++)
        {
            var blockOffset = b * BlockSize;
            // A LATER block that doesn't carry the marker is unused/end-of-catalog padding, not
            // corruption — stop reading further blocks, but keep every entry already found. Only
            // block 0 failing this check is fatal (checked above): that would mean the fundamental
            // block-size/offset assumption itself is wrong, not merely that the catalog is short.
            if (b > 0 && ReadGuid(catalog, blockOffset) != IdentifierGuid)
                break;

            var blockEnd = blockOffset + BlockSize;
            var pos = blockOffset + BlockHeaderSize;
            // Bounds proof: pos+EntrySize<=blockEnd is the loop guard, and blockEnd<=catalog.Length by
            // construction of blockCount above, so every fixed offset read below (all <= EntrySize=128
            // bytes from pos) is transitively in-bounds — no separate per-field bounds check needed.
            while (pos + EntrySize <= blockEnd && entries.Count < MaxEntries)
            {
                var entryType = BinaryPrimitives.ReadUInt64LittleEndian(catalog.AsSpan(pos + EntryTypeOffset, 8));
                if (entryType != 0)
                {
                    if (TryDecodeEntry(catalog, pos, out var entry))
                        entries.Add(entry);
                    else
                        corrupt++; // a non-empty-looking slot that failed plausibility — isolated, never loses a neighbor
                }
                pos += EntrySize;
            }
        }

        // A recognized header with SOME non-empty-looking slots that ALL failed plausibility means the
        // per-entry offsets above are probably wrong, not that the volume genuinely has zero shadow
        // copies. Never claim a confident "zero found" here — that distinction is the collector's job,
        // and it must not be misled into treating an offset bug as a clean negative result.
        if (entries.Count == 0 && corrupt > 0)
            return Unrecognized(catalog,
                $"the catalogue header matched, but {corrupt:N0} non-empty entry slot(s) all failed a " +
                "plausibility check (implausible creation timestamp / empty identifiers) — this parser's " +
                "entry-field offsets are probably wrong");

        return new VssCatalogParseResult(VssCatalogStatus.Parsed, entries, corrupt,
            entries.Count == 0
                ? "parsed without error; every catalogue slot was empty (unused)"
                : $"parsed without error; {entries.Count:N0} entry(ies) found",
            DiagnosticHexDump: null);
    }

    private static VssCatalogParseResult Unrecognized(byte[] catalog, string reason)
    {
        var dumpLength = Math.Min(DiagnosticDumpBytes, catalog.Length);
        return new VssCatalogParseResult(VssCatalogStatus.Unrecognized, Array.Empty<VssCatalogEntry>(), 0, reason,
            Convert.ToHexString(catalog.AsSpan(0, dumpLength)));
    }

    /// <summary>Decode one candidate entry, accepting it only if it is PLAUSIBLE — a real-looking
    /// creation FILETIME and at least one non-empty identifier GUID — never on the strength of the
    /// entry-type field alone, since that field's exact expected value is itself an unconfirmed offset
    /// guess (see the class-level confidence note).</summary>
    private static bool TryDecodeEntry(byte[] catalog, int entryStart, out VssCatalogEntry entry)
    {
        entry = null!;
        var storeId = ReadGuid(catalog, entryStart + EntryStoreIdOffset);
        var setId = ReadGuid(catalog, entryStart + EntrySetIdOffset);
        var volumeSize = BinaryPrimitives.ReadUInt64LittleEndian(catalog.AsSpan(entryStart + EntryVolumeSizeOffset, 8));
        var fileTime = BinaryPrimitives.ReadInt64LittleEndian(catalog.AsSpan(entryStart + EntryCreatedOffset, 8));

        if (storeId == Guid.Empty && setId == Guid.Empty)
            return false; // no real identity decoded at these offsets — not a plausible entry
        if (fileTime <= 0)
            return false;

        DateTimeOffset created;
        try { created = DateTimeOffset.FromFileTime(fileTime); }
        catch (ArgumentOutOfRangeException) { return false; }

        // Generous sanity window — VSS shipped with Windows XP (2001); reject only values that could
        // not possibly be a real creation time (a misread offset landing on unrelated bytes).
        if (created.Year is < 2001 or > 2100)
            return false;

        entry = new VssCatalogEntry(setId, storeId, created, volumeSize);
        return true;
    }

    private static Guid ReadGuid(byte[] buffer, int offset) => new(buffer.AsSpan(offset, 16));

    // ---- widened failure-path diagnostics (2026-09-08 real-host round) --------------------------
    //
    // The first real-host run returned a full 65,536-byte buffer that is all zeros — so the block-0
    // GUID self-check correctly failed closed, but that alone cannot tell apart three different
    // causes: (1) block 0 is legitimately unused padding and real content lives in a later 16 KB
    // block, (2) the reader's sparse-run handling zero-filled a hole that shouldn't be there, or
    // (3) the reader resolved to the wrong record/clusters entirely. These three methods are called
    // ONLY on that same failure path (never on a successful parse, never as a fact field) to gather
    // enough structure/metadata to separate the three — never file CONTENT beyond the header bytes
    // already being dumped by <see cref="Unrecognized"/>.

    private const int DiagnosticBlockHeaderBytes = 64;

    /// <summary>DIAGNOSTIC ONLY. The first <see cref="DiagnosticBlockHeaderBytes"/> bytes of every
    /// 16 KB block boundary the buffer is long enough to reach (0 / 16384 / 32768 / 49152 for a
    /// confirmed-size 65,536-byte catalog), each labeled by block index and offset. If block 0 is
    /// genuinely empty padding and a later block carries the identifier GUID, this finds it directly.</summary>
    internal static string DescribeBlockHeaders(byte[] catalog)
    {
        var lines = new List<string>();
        for (var b = 0; (long)b * BlockSize < catalog.Length; b++)
        {
            var offset = b * BlockSize;
            var len = Math.Min(DiagnosticBlockHeaderBytes, catalog.Length - offset);
            lines.Add($"block {b} (offset {offset:N0}): {Convert.ToHexString(catalog.AsSpan(offset, len))}");
        }
        return string.Join(" | ", lines);
    }

    /// <summary>DIAGNOSTIC ONLY. Total non-zero byte count over the whole buffer and the offset of the
    /// FIRST non-zero byte — the single most decisive number for telling "the reader handed back a
    /// zero-filled hole" (entire buffer zero) apart from "real content sits later in the file" (a
    /// non-zero offset, likely past block 0) or "some content, but not where the header should be".</summary>
    internal static string DescribeNonZeroCensus(byte[] catalog)
    {
        var firstNonZero = -1;
        var nonZeroCount = 0;
        for (var i = 0; i < catalog.Length; i++)
        {
            if (catalog[i] == 0) continue;
            nonZeroCount++;
            if (firstNonZero < 0) firstNonZero = i;
        }
        return nonZeroCount == 0
            ? $"entire buffer is zero (all {catalog.Length:N0} bytes)"
            : $"{nonZeroCount:N0} non-zero byte(s) of {catalog.Length:N0} total; first non-zero byte at offset {firstNonZero:N0}";
    }

    /// <summary>DIAGNOSTIC ONLY. Brute-force scan of the WHOLE buffer (not just block boundaries) for
    /// the 16-byte VSS identifier GUID pattern — cheap at this buffer size (tens of KB). If the block
    /// size/header-offset assumption is wrong, this finds wherever the real anchor actually sits;
    /// if it finds nothing anywhere, the buffer plausibly holds no VSS structure at all (cause 1 with
    /// content elsewhere, or a wrong record entirely — cause 3).</summary>
    internal static string DescribeIdentifierGuidOffsets(byte[] catalog)
    {
        var pattern = IdentifierGuid.ToByteArray();
        var offsets = new List<int>();
        for (var i = 0; i + pattern.Length <= catalog.Length; i++)
        {
            if (catalog.AsSpan(i, pattern.Length).SequenceEqual(pattern))
                offsets.Add(i);
        }
        return offsets.Count == 0
            ? "the VSS identifier GUID pattern appears nowhere in the buffer, at any offset"
            : $"the VSS identifier GUID pattern appears at offset(s): {string.Join(", ", offsets.Select(o => o.ToString("N0")))}";
    }

    // ---- STORE-file support (Gateway #15 amendment W6, 2026-09-08 real-host round) ---------------
    //
    // The catalog file on the real host turned out to be ALLOCATED BUT UNINITIALIZED (InitializedSize
    // 0 — NTFS defines every byte past that as reading zero, so the reader was correct and the file
    // genuinely holds nothing), while `vssadmin` still reported a live shadow copy. The metadata
    // therefore lives in the STORE files, which are named `{store-GUID}{3808876b-...}` in the same
    // directory — one per shadow copy.
    //
    // That naming is the load-bearing signal here, and it needs NO byte-offset guessing: the store
    // GUID is in the FILENAME. The store header's identifier GUID is used only to CONFIRM the file
    // really is a VSS store. Creation time is the one field still read from unconfirmed offsets, so
    // it is emitted only when unambiguous (see TryFindCreationTime) and withheld otherwise rather
    // than risking a mislabelled timestamp in an evidentiary record.

    /// <summary>A store file's name is `{store-GUID}{3808876b-c176-4e48-b7ae-04046e6cc752}`. Returns
    /// the leading store GUID, or null when the name is not that shape (the bare catalog filename,
    /// which is only the identifier GUID with no prefix, correctly returns null).</summary>
    internal static Guid? TryParseStoreFileName(string fileName)
    {
        var suffix = IdentifierGuid.ToString("B");
        if (fileName.Length <= suffix.Length ||
            !fileName.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            return null;
        return Guid.TryParse(fileName[..^suffix.Length], out var storeId) ? storeId : null;
    }

    /// <summary>True when a store file's header opens with the VSS identifier GUID — the same
    /// self-check the catalog uses, and the only structural claim about a store this round makes.</summary>
    internal static bool StoreHeaderIsRecognized(byte[] prefix) =>
        prefix.Length >= 16 && ReadGuid(prefix, 0) == IdentifierGuid;

    // Candidate creation times are accepted only inside this window. VSS stores are a live-system
    // artifact, so a real snapshot timestamp cannot predate the format's existence or sit in the
    // future; a tight window is what makes a single unambiguous hit trustworthy without confirmed
    // offsets. Deliberately narrower than the catalog entries' 2001-2100 plausibility check.
    private static readonly DateTimeOffset StoreTimeFloor = new(2010, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private const int StoreHeaderScanBytes = 512;

    /// <summary>Every offset in the store header holding a FILETIME that decodes to a plausible
    /// snapshot time. Returned as a list rather than a single value BECAUSE the store header's field
    /// offsets are not confirmed: the caller emits a creation time only when there is exactly one
    /// candidate, and discloses the full list otherwise instead of guessing which one is right.</summary>
    internal static IReadOnlyList<(int Offset, DateTimeOffset Value)> FindCreationTimeCandidates(
        byte[] prefix, DateTimeOffset nowUtc)
    {
        var found = new List<(int, DateTimeOffset)>();
        var limit = Math.Min(prefix.Length, StoreHeaderScanBytes);
        for (var i = 0; i + 8 <= limit; i += 8)
        {
            var raw = BitConverter.ToInt64(prefix, i);
            if (raw <= 0)
                continue;
            DateTimeOffset value;
            try { value = DateTimeOffset.FromFileTime(raw); }
            catch (ArgumentOutOfRangeException) { continue; }
            if (value >= StoreTimeFloor && value <= nowUtc)
                found.Add((i, value.ToUniversalTime()));
        }
        return found;
    }
}
