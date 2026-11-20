using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Internal lookup over <c>$UsnJrnl:$J</c> for the deleted-files collector: (record, sequence) of a
/// DIRECTORY to its latest name and parent, and (record, sequence, name) of any file to its latest
/// FILE_DELETE time. The journal keeps naming a directory after its MFT record has been reused, which
/// is what lets a deleted folder's path be rebuilt. Not a fact source — the journal's own facts
/// belong to the NTFS $UsnJrnl sub-collector. Reuses <see cref="UsnJrnlCollector.ParseRecord"/>.
/// </summary>
internal sealed class UsnJournalLookup
{
    private const uint AttrDirectory = 0x10;
    private const uint ReasonDelete = (uint)UsnJrnlCollector.UsnReason.FileDelete;
    private const uint ReasonRenameOld = (uint)UsnJrnlCollector.UsnReason.RenameOldName;
    private const uint ReasonRenameNew = (uint)UsnJrnlCollector.UsnReason.RenameNewName;
    private const long MaxJournalBytes = 512L * 1024 * 1024;
    private const int ChunkBytes = 8 * 1024 * 1024;
    internal const int MaxDirectories = 1_000_000;
    internal const int MaxDeletes = 2_000_000;

    public readonly record struct JournalDir(string Name, long ParentRecord, ushort ParentSequence);

    private readonly Dictionary<(long Record, ushort Sequence), JournalDir> _dirs = new();
    private readonly Dictionary<(long Record, ushort Sequence), (long Time, string Name)> _deletes = new();

    public long RecordsRead { get; private set; }
    public long FirstTimestamp { get; private set; }
    public long LastTimestamp { get; private set; }
    public bool Capped { get; private set; }
    public int SkippedCorrupt { get; private set; }
    public int SkippedUnsupported { get; private set; }
    public long StartOffset { get; private set; }
    public long TotalLength { get; private set; }
    public int DirectoryCount => _dirs.Count;
    public int DeleteCount => _deletes.Count;

    public bool TryGetDirectory(long record, ushort sequence, out JournalDir dir) => _dirs.TryGetValue((record, sequence), out dir);

    /// <summary>The FILE_DELETE time (FILETIME) for the file whose MFT record is now at <paramref name="currentSequence"/>.
    /// NTFS bumps the sequence when it frees the record, but the delete's journal record carries the
    /// sequence the file had WHILE ALIVE, so seq-1 is tried first (0 is skipped on wrap) and the current
    /// value second for a driver that logs after the bump. Null when the journal has no such delete.</summary>
    public long? DeleteTime(long record, ushort currentSequence, string? fileName)
    {
        var prior = (ushort)(currentSequence - 1);
        if (prior == 0) prior = 0xFFFF;
        // The delete's own name must match the row's, so a reused record number cannot lend its delete time to another file.
        if (_deletes.TryGetValue((record, prior), out var d) && string.Equals(d.Name, fileName, StringComparison.OrdinalIgnoreCase)) return d.Time;
        return _deletes.TryGetValue((record, currentSequence), out d) && string.Equals(d.Name, fileName, StringComparison.OrdinalIgnoreCase) ? d.Time : null;
    }

    /// <summary>Test seam and loader core: fold one decoded USN record in (records must arrive in journal order).</summary>
    internal void Add(UsnJrnlCollector.UsnEntry e)
    {
        RecordsRead++;
        if (e.TimestampFileTime > 0)
        {
            if (FirstTimestamp == 0 || e.TimestampFileTime < FirstTimestamp) FirstTimestamp = e.TimestampFileTime;
            if (e.TimestampFileTime > LastTimestamp) LastTimestamp = e.TimestampFileTime;
        }
        var record = (long)(e.FileReferenceNumber & 0x0000FFFFFFFFFFFFUL);
        var seq = (ushort)(e.FileReferenceNumber >> 48);
        var key = (record, seq);

        if ((e.Reason & ReasonDelete) != 0)
        {
            if (_deletes.ContainsKey(key) || _deletes.Count < MaxDeletes) _deletes[key] = (e.TimestampFileTime, e.FileName);
            else Capped = true;
        }

        if ((e.FileAttributes & AttrDirectory) == 0 || e.FileName.Length == 0) return;
        // An old-name-only record describes the name BEFORE a rename; the new-name record follows it.
        if ((e.Reason & ReasonRenameOld) != 0 && (e.Reason & ReasonRenameNew) == 0) return;
        if (!_dirs.ContainsKey(key) && _dirs.Count >= MaxDirectories) { Capped = true; return; }
        _dirs[key] = new JournalDir(e.FileName,
            (long)(e.ParentFileReferenceNumber & 0x0000FFFFFFFFFFFFUL), (ushort)(e.ParentFileReferenceNumber >> 48));
    }

    /// <summary>Stream the journal tail once in fixed chunks (bounded memory), carrying a record that
    /// straddles a chunk edge into the next read.</summary>
    internal static UsnJournalLookup LoadFromStream(Stream stream, long firstNonSparseOffset, CancellationToken ct, long capBytes = MaxJournalBytes)
    {
        var lookup = new UsnJournalLookup();
        // An unknown length must not turn into a whole-stream read: the caller degrades to MFT-only and discloses.
        var total = stream.Length;
        lookup.TotalLength = total;
        // 4 KiB alignment keeps the start on a record boundary as often as the journal allows.
        var start = Math.Max(firstNonSparseOffset > 0 ? firstNonSparseOffset : 0, Math.Max(0, total - capBytes)) & ~4095L;
        lookup.StartOffset = start;
        stream.Seek(start, SeekOrigin.Begin);

        var buf = new byte[ChunkBytes];
        var bufStart = start; // stream offset of buf[0]
        var carry = 0;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var read = 0;
            while (carry + read < buf.Length)
            {
                var n = stream.Read(buf, carry + read, buf.Length - carry - read);
                if (n == 0) break;
                read += n;
            }
            var len = carry + read;
            var eof = read == 0;
            int skipped = 0, unsupported = 0;
            var pos = UsnJrnlCollector.Walk(buf.AsSpan(0, len), eof, bufStart, e => { lookup.Add(e); return true; }, ref skipped, ref unsupported);
            lookup.SkippedCorrupt += skipped;
            lookup.SkippedUnsupported += unsupported;
            bufStart += pos;
            if (eof) break;
            carry = len - pos;
            if (carry > 0) Buffer.BlockCopy(buf, pos, buf, 0, carry);
        }
        return lookup;
    }

    /// <summary>Open $Extend\$UsnJrnl:$J through the raw-volume reader and build the lookup. Returns null
    /// (with a footprint line saying why) when the journal is absent, disabled or unreadable; never throws.</summary>
    internal static UsnJournalLookup? TryLoad(string moduleId, CollectionContext context, string sub, CancellationToken ct)
    {
        try
        {
            var drive = RawVolume.DriveLetter(context.TargetPath);
            if (drive is null)
            {
                Note(context, moduleId, sub, "no drive letter could be derived from the target");
                return null;
            }
            using var raw = WindowsRawVolumeReader.TryOpen(moduleId, context);
            if (raw is null)
            {
                Note(context, moduleId, sub, "the raw-volume reader could not be opened (its own reason is disclosed above)");
                return null;
            }
            var handle = raw.OpenNamedStream(moduleId, context, $@"{drive}:\$Extend\$UsnJrnl", "$J");
            if (handle is not { } h)
            {
                Note(context, moduleId, sub, "$Extend\\$UsnJrnl:$J could not be opened on the raw route — the change journal is absent, disabled or unreadable");
                return null;
            }
            using var stream = h.Stream;
            var lookup = LoadFromStream(stream, h.FirstNonSparseOffset, ct);
            context.Footprint.Record(FootprintKind.Other, moduleId, lookup.Describe(sub));
            return lookup;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex) // degrade and disclose on ANY failure — a hostile $J must never cost the MFT-only result
        {
            Note(context, moduleId, sub, $"reading the journal failed ({ex.GetType().Name}: {ex.Message})");
            return null;
        }
    }

    internal static void Note(CollectionContext context, string moduleId, string sub, string why) =>
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{sub}: the change journal could not be used to recover file paths. $UsnJrnl path recovery unavailable — {why}. Paths were resolved from the $MFT directory index only; " +
            "a deleted file whose parent directory's MFT record was reused stays unlocated, and no deletion time was filled from the journal (a Recycle Bin $I time still fills it). " +
            "Read-only raw route, no file API on $J, no timestamp touched.");

    internal string Describe(string sub)
    {
        static string Iso(long ft) { try { return DateTime.FromFileTimeUtc(ft).ToString("yyyy-MM-dd HH:mm:ss 'UTC'"); } catch (ArgumentOutOfRangeException) { return "unknown"; } }
        var span = FirstTimestamp > 0 ? $"{Iso(FirstTimestamp)} to {Iso(LastTimestamp)}" : "no timestamps";
        return $"{sub}: $UsnJrnl used as an internal lookup to rebuild deleted-directory paths and deletion times (the journal's own " +
               $"artefacts belong to the NTFS $UsnJrnl artefact type). Read {RecordsRead:N0} journal record(s) from stream offset " +
               $"{StartOffset:N0} of {TotalLength:N0} (the last {MaxJournalBytes / (1024 * 1024):N0} MB at most, read once in " +
               $"{ChunkBytes / (1024 * 1024)} MB chunks); journal time span {span}; lookup holds {DirectoryCount:N0} directory " +
               $"identities and {DeleteCount:N0} delete events" +
               (Capped ? $" (a map cap of {MaxDirectories:N0} directories / {MaxDeletes:N0} deletes was reached, so the newest entries were refused: records arrive oldest-first and new keys are not accepted once the map is full)" : "") +
               (SkippedCorrupt + SkippedUnsupported > 0 ? $"; {SkippedCorrupt:N0} corrupt or misaligned record position(s) and {SkippedUnsupported:N0} unsupported-version (V1/V4) record(s) were skipped" : "") +
               ". A wrapped journal only remembers its recent history, so a folder removed before that span stays unlocated.";
    }
}
