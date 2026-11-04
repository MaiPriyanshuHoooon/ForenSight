using Microsoft.Data.Sqlite;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// Gateway #11 feature spec (docs/gateways/deleted-file-recovery-quicklook-thumbnails.md), §15
/// (REAL-HARDWARE FINDINGS) authoritative over the earlier §0-§14 body. Parses the macOS QuickLook
/// thumbnail cache (<c>index.sqlite</c> joined to <c>thumbnails.data</c>) — proof a file was
/// previewed, even long after the file itself is gone.
///
/// NOT an independent collector: §15.2 confirmed the cache directory is a kernel-enforced
/// DataVault, unreadable live even as root with Full Disk Access. §15.3 confirmed the seal does
/// NOT follow into a read-only APFS snapshot mount. So this is a CONSUMER of
/// <see cref="MacDeletedCollector"/>'s opt-in snapshot mount-and-diff tier — every entry point here
/// takes an already-mounted snapshot root, never mounts anything itself, and is called from inside
/// <see cref="MacDeletedCollector.MountOneSnapshotAndDiffAsync"/>.
///
/// Path (§15.1, verified on real hardware): nested one level deeper than every published DFIR
/// writeup — under <c>com.apple.quicklook.ThumbnailsAgent</c>, not the classic flat path — resolved
/// via a bounded two-level glob under <c>/private/var/folders</c> (§2 option 3) rather than
/// per-user <c>getconf</c> impersonation, so every local account's cache is covered in one pass.
///
/// Schema is UNVERIFIED (gateway §3 [TK]): exact column names, pixel format, and whether width/
/// height are stored per-row are all unconfirmed against a real host. Every read here matches
/// columns BY NAME against <c>PRAGMA table_info</c> output rather than hardcoding an assumed
/// layout, and degrades to a disclosed "schema mismatch" skip — never a crash — when a required
/// column isn't found, the same per-row/per-table fault isolation every other byte-parser in this
/// codebase already uses.
/// </summary>
internal static class QuickLookThumbnailCollector
{
    internal const string Sub = "QuickLook Thumbnail Cache";

    // §15.1: verified on a real host — the classic DARWIN_USER_CACHE_DIR/com.apple.QuickLook.thumbnailcache
    // path does not exist on current macOS; it is nested one level deeper under this agent folder.
    private const string CacheRelativePath = "com.apple.quicklook.ThumbnailsAgent/com.apple.QuickLook.thumbnailcache";

    private const int RowCap = 20_000;

    // Decode-bomb bounds (Lab Mode only) — the bitmap bytes are attacker/seized-media-controlled.
    private const long MaxThumbnailBytes = 64L * 1024 * 1024;
    private const int MaxThumbnailDimension = 4096;

    internal readonly record struct QuickLookRow(
        string? SourcePath, string? SourceVolume, string StillExists, string? LastHitDate,
        long? Offset, long? Length, long? Width, long? Height, string CacheDir, string? FidelityNote);

    /// <summary>Bounded two-level glob (§2 option 3, LOCKED recommendation): every local account's
    /// cache in one pass, no per-user getconf impersonation, no full-disk crawl.</summary>
    internal static IReadOnlyList<string> FindCacheDirs(string mountedRoot, out int deniedPaths)
    {
        var hits = new List<string>();
        deniedPaths = 0;
        var foldersRoot = Path.Combine(mountedRoot, "private", "var", "folders");
        foreach (var l1 in SafeEnumerateDirs(foldersRoot, ref deniedPaths))
            foreach (var l2 in SafeEnumerateDirs(l1, ref deniedPaths))
            {
                // Probed by enumerating rather than Directory.Exists, which returns false for a denial
                // exactly as it does for an absence — the difference between "QuickLook was never used"
                // and "we were not allowed to look", which must never be conflated in a report.
                // Split first: a '/'-joined constant passed whole to Path.Combine leaves mixed separators off-macOS.
                var cache = Path.Combine(l2, "C", Path.Combine(CacheRelativePath.Split('/')));
                try
                {
                    _ = new DirectoryInfo(cache).EnumerateFileSystemInfos().GetEnumerator().MoveNext();
                    hits.Add(cache);
                }
                catch (UnauthorizedAccessException) { deniedPaths++; hits.Add(cache); }
                catch (DirectoryNotFoundException) { }
                catch (IOException) { deniedPaths++; }
            }
        return hits;
    }

    // Counts denials instead of discarding them: a swallowed EACCES here made a permission failure
    // indistinguishable from an empty cache, which is the FsEventsCollector fabrication class.
    private static IEnumerable<string> SafeEnumerateDirs(string path, ref int deniedPaths)
    {
        try { return Directory.EnumerateDirectories(path).ToList(); }
        catch (UnauthorizedAccessException) { deniedPaths++; return Array.Empty<string>(); }
        catch (DirectoryNotFoundException) { return Array.Empty<string>(); }
        catch (IOException) { deniedPaths++; return Array.Empty<string>(); }
    }

    /// <summary>Entry point called from inside an already-mounted snapshot (gateway §15.4 point 1 —
    /// sequencing is mount → read → unmount, owned by the caller). <paramref name="mountedRoot"/> is
    /// the snapshot's root; <paramref name="mountPoint"/> is the LIVE volume root the §5/§9 three-
    /// state existence check compares against.</summary>
    public static async Task<IReadOnlyList<Fact>> CollectFromMountAsync(
        string moduleId, CollectionContext context, string mountedRoot, string mountPoint, string scratchDir, CancellationToken ct)
    {
        var dirs = FindCacheDirs(mountedRoot, out int deniedPaths);
        if (deniedPaths > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: {deniedPaths} path(s) under '/private/var/folders' could NOT be listed — permission " +
                "denied, not empty. Any account whose cache lives under a denied path is NOT covered by the " +
                "counts below, and its absence here is NOT evidence that QuickLook was unused for that account.");
        if (dirs.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, deniedPaths > 0
                ? $"{Sub}: no readable cache directory found under the mounted snapshot, AND {deniedPaths} " +
                  "path(s) were denied. This result is INCONCLUSIVE — it does NOT establish that QuickLook was " +
                  "never used on this volume."
                : $"{Sub}: no cache directory found under the mounted snapshot at the bounded glob " +
                  "'/private/var/folders/*/*/C/" + CacheRelativePath + "' for any local account, and every " +
                  "candidate path was readable — QuickLook was never used, the cache was reset " +
                  "(qlmanage -r cache), or no local-account cache exists on this volume. Empty, disclosed.");
            return Array.Empty<Fact>();
        }

        var facts = new List<Fact>();
        foreach (var dir in dirs)
        {
            ct.ThrowIfCancellationRequested();
            facts.AddRange(await ReadOneCacheAsync(moduleId, context, dir, mountPoint, scratchDir, ct));
        }
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: read {dirs.Count} local-account cache(s) inside the mounted snapshot — {facts.Count} " +
            "thumbnail record(s) recovered (metadata-only unless --lab; --lab additionally decodes bitmap " +
            "bytes for source-file-gone rows only, per gateway §8).");
        return facts;
    }

    private static async Task<IReadOnlyList<Fact>> ReadOneCacheAsync(
        string moduleId, CollectionContext context, string cacheDir, string mountPoint, string scratchDir, CancellationToken ct)
    {
        var indexPath = Path.Combine(cacheDir, "index.sqlite");
        if (!File.Exists(indexPath))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: '{cacheDir}' has no index.sqlite — skipped.");
            return Array.Empty<Fact>();
        }

        var cachedUser = await StatOwnerUserAsync(moduleId, context, cacheDir, ct);

        // §15.4 point 5: an unspecced bonus source. Disclosed, not silently dropped, and not parsed
        // this round — its schema was never researched, and guessing at one would violate the same
        // "parse defensively, don't invent a layout" rule the confirmed tables are held to.
        var cloudDb = Path.Combine(cacheDir, "cloudthumbnails.db");
        if (File.Exists(cloudDb))
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{cloudDb}' (iCloud-synced thumbnails) present alongside index.sqlite — schema " +
                "unresearched (gateway §15.4 point 5), deliberately NOT parsed this round.");

        // Mandatory reuse (task spec): the on-target path is never opened read-write; the WAL-copy-to-
        // scratch path is exercised whenever a live cache daemon left a non-empty -wal behind (§15.5 —
        // measured 1.2MB on a real host, holding the newest, most evidentially interesting rows).
        // Gateway §13 requires naming every artifact opened, by path. Recorded here because the
        // immutable-open branch of BrowserSqliteAcquisition records nothing of its own.
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: opening '{indexPath}' read-only. It lives inside a 'mount_apfs -o ro' snapshot mount, so " +
            "this read canNOT update its atime — the kernel refuses writes to that mount. The thumbnailed " +
            "source files themselves are never opened, so their timestamps are untouched.");
        using var conn = await BrowserSqliteAcquisition.OpenAsync(indexPath, scratchDir, moduleId, Sub, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode));
        if (conn is null)
            return Array.Empty<Fact>(); // OpenAsync already disclosed why

        try
        {
            return await ReadRowsAsync(conn, moduleId, cacheDir, mountPoint, cachedUser, context, ct);
        }
        catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{indexPath}' query failed ({ex.GetType().Name}: {ex.Message}) — skipped, other caches unaffected.");
            return Array.Empty<Fact>();
        }
        catch (SqliteException ex) when (!ct.IsCancellationRequested && SubArtifactRunner.HostileReason(ex) is { } why)
        {
            // Not under a SubArtifactRunner: disclose this store's stop here so the rest of the tier survives.
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: '{indexPath}' skipped — {why}");
            return Array.Empty<Fact>();
        }
    }

    private static async Task<string?> StatOwnerUserAsync(string moduleId, CollectionContext context, string cacheDir, CancellationToken ct)
    {
        const string stat = "/usr/bin/stat";
        if (!File.Exists(stat))
            return null;
        try
        {
            // %Su: BSD stat's symbolic (string) owner name — one call, no separate UID->username map.
            var (exit, stdout, _) = await ProcessRunner.RunAsync(stat, new[] { "-f", "%Su", cacheDir },
                moduleId, Sub, context.Footprint, ct, TimeSpan.FromSeconds(10));
            return exit == 0 ? stdout.Trim() : null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or TimeoutException or InvalidOperationException)
        {
            return null;
        }
    }

    private static async Task<IReadOnlyList<Fact>> ReadRowsAsync(
        SqliteConnection conn, string moduleId, string cacheDir, string mountPoint, string? cachedUser,
        CollectionContext context, CancellationToken ct)
    {
        var rows = await QueryRowsAsync(conn, cacheDir, mountPoint, context.Footprint, moduleId, ct);
        var facts = new List<Fact>(rows.Count);
        foreach (var r in rows)
        {
            ct.ThrowIfCancellationRequested();
            string? b64 = null;
            var fidelity = r.FidelityNote;

            // Live Triage never opens thumbnails.data (§8). Lab Mode extracts ONLY source-file-gone
            // rows — the ones with actual evidentiary weight — mirroring Gateway #16's "only the
            // qualifying subset gets a decode" discipline and bounding decode-bomb exposure.
            if (context.LabMode && r.StillExists == "false")
            {
                var (bytes, extractNote) = await ExtractThumbnailBytesAsync(r, ct);
                if (extractNote is not null)
                    fidelity = Append(fidelity, extractNote);
                if (bytes is not null)
                {
                    var (base64, decodeNote) = TryDecode(bytes, r.Width, r.Height);
                    b64 = base64;
                    if (decodeNote is not null)
                        fidelity = Append(fidelity, decodeNote);
                }
            }

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["source_path"] = r.SourcePath,
                ["source_volume"] = r.SourceVolume,
                ["source_still_exists"] = r.StillExists,
                ["cached_user"] = cachedUser,
                ["last_hit_date"] = r.LastHitDate,
                ["bitmap_offset"] = r.Offset?.ToString(),
                ["bitmap_length"] = r.Length?.ToString(),
                ["width"] = r.Width?.ToString(),
                ["height"] = r.Height?.ToString(),
                ["thumbnail_base64"] = b64,
                ["extraction_fidelity"] = fidelity,
            }));
        }
        return facts;
    }

    /// <summary>Schema-defensive join core — pure enough to unit-test directly against a synthetic
    /// in-memory DB (no mount, no root). Matches columns BY NAME via <c>PRAGMA table_info</c>;
    /// missing required columns degrade to a disclosed schema-mismatch skip, never a crash (§12).</summary>
    internal static async Task<IReadOnlyList<QuickLookRow>> QueryRowsAsync(
        SqliteConnection conn, string cacheDir, string mountPoint, FootprintLog footprint, string moduleId, CancellationToken ct)
    {
        var rows = new List<QuickLookRow>();
        // 'basic_files' is the REAL table on macOS 26 — verified by dumping the schema out of a mounted
        // snapshot. 'files' is kept as a fallback for older layouts, but it does not exist on this host.
        var filesTable = "basic_files";
        var filesCols = await GetColumnNamesAsync(conn, filesTable, ct);
        if (filesCols.Count == 0) { filesTable = "files"; filesCols = await GetColumnNamesAsync(conn, filesTable, ct); }
        var thumbCols = await GetColumnNamesAsync(conn, "thumbnails", ct);
        if (filesCols.Count == 0 || thumbCols.Count == 0)
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{cacheDir}' — neither 'basic_files' nor 'files', and/or 'thumbnails', was found (schema drift or a " +
                "corrupt index.sqlite) — schema mismatch, this cache skipped per gateway §12.");
            return rows;
        }

        var pathCol = FindColumn(filesCols, "path", "file_path");
        var folderCol = FindColumn(filesCols, "folder", "directory", "dir");
        var nameCol = FindColumn(filesCols, "file_name", "filename", "name");
        var fsIdCol = FindColumn(filesCols, "fileId", "fs_id", "file_id", "id");
        var volCol = FindColumn(filesCols, "fsid", "volume_id", "volume_uuid", "store_id", "storeid", "vol_id");
        var hitDateFilesCol = FindColumn(filesCols, "last_hit_date", "hit_date");

        if (fsIdCol is null || (pathCol is null && (folderCol is null || nameCol is null)))
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{cacheDir}' — 'files' table missing a resolvable identifier or path column " +
                $"(columns seen: {string.Join(", ", filesCols)}) — schema mismatch, skipped per gateway §12 " +
                "(exact column names are unverified per gateway §3).");
            return rows;
        }

        var fkCol = FindColumn(thumbCols, "file_id", "fs_id", "fileId");
        var offsetCol = FindColumn(thumbCols, "bitmapdata_location", "offset", "data_offset");
        var lengthCol = FindColumn(thumbCols, "bitmapdata_length", "length", "size", "data_length");
        if (fkCol is null || offsetCol is null || lengthCol is null)
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{cacheDir}' — 'thumbnails' table missing a resolvable join/offset/length column " +
                $"(columns seen: {string.Join(", ", thumbCols)}) — schema mismatch, skipped per gateway §12.");
            return rows;
        }
        var widthCol = FindColumn(thumbCols, "width", "w");
        var heightCol = FindColumn(thumbCols, "height", "h");
        var hitDateThumbCol = FindColumn(thumbCols, "last_hit_date", "hit_date", "timestamp");

        var pathExpr = pathCol is not null ? $"f.{Q(pathCol)}" : $"(f.{Q(folderCol!)} || '/' || f.{Q(nameCol!)})";
        var select = new List<string> { $"f.{Q(fsIdCol)} AS fs_id", $"{pathExpr} AS src_path", $"t.{Q(offsetCol)} AS off", $"t.{Q(lengthCol)} AS len" };
        if (volCol is not null) select.Add($"f.{Q(volCol)} AS vol");
        if (hitDateFilesCol is not null) select.Add($"f.{Q(hitDateFilesCol)} AS hitf");
        if (hitDateThumbCol is not null) select.Add($"t.{Q(hitDateThumbCol)} AS hitt");
        if (widthCol is not null) select.Add($"t.{Q(widthCol)} AS w");
        if (heightCol is not null) select.Add($"t.{Q(heightCol)} AS h");

        using var cmd = conn.CreateCommand();
        // Every identifier is quoted+escaped via Q() (never string-concatenated raw) — the schema
        // itself is attacker/seized-media-controlled, so a hostile column name must not break out
        // of its identifier slot. RowCap bounds a hostile/oversized table.
        // Reads one past the cap so a truncated result can be DETECTED and disclosed by number, rather
        // than the recovered count silently reading as the whole cache.
        cmd.CommandText = $"SELECT {string.Join(", ", select)} FROM {Q(filesTable)} f JOIN thumbnails t " +
                           $"ON t.{Q(fkCol)} = f.{Q(fsIdCol)} LIMIT {RowCap + 1}";
        using var reader = await cmd.ExecuteReaderAsync(ct);
        int rowsSeen = 0;
        // Buffer first, probe the filesystem after the statement is done: probing per row would run inside the statement's time budget.
        var raw = new List<(string? Src, string? Vol, string? Hit, long? Off, long? Len, long? W, long? H)>();
        while (await reader.ReadAsync(ct))
        {
            ct.ThrowIfCancellationRequested();
            if (++rowsSeen > RowCap)
            {
                footprint.Record(FootprintKind.Other, moduleId,
                    $"{Sub}: '{cacheDir}' has MORE than the {RowCap:N0}-row cap this tier reads; the remaining " +
                    "rows were NOT examined and are not reported either way. The counts below are a TRUNCATED " +
                    "view of this cache, not its full contents.");
                break;
            }
            var srcPath = reader["src_path"] is DBNull ? null : reader["src_path"]?.ToString();
            var vol = volCol is not null && reader["vol"] is not DBNull ? reader["vol"].ToString() : null;
            var hitDate = hitDateThumbCol is not null && reader["hitt"] is not DBNull ? FormatHitDate(reader["hitt"])
                        : hitDateFilesCol is not null && reader["hitf"] is not DBNull ? FormatHitDate(reader["hitf"])
                        : null;
            // SQLite columns are untyped whatever their declared affinity, so a seized index.sqlite can
            // hold a BLOB or a string where an integer belongs. Convert.ToInt64 throws Format/InvalidCast/
            // Overflow there — none of them a SqliteException — and the escape discarded the whole APFS
            // tier, including deleted files the raw tier had already recovered.
            long? offset = AsInt64(reader["off"]);
            long? length = AsInt64(reader["len"]);
            long? width = widthCol is not null ? AsInt64(reader["w"]) : null;
            long? height = heightCol is not null ? AsInt64(reader["h"]) : null;

            raw.Add((srcPath, vol, hitDate, offset, length, width, height));
        }
        foreach (var r in raw)
        {
            var (stillExists, note) = ResolveLiveness(r.Src, mountPoint);
            rows.Add(new QuickLookRow(r.Src, r.Vol, stillExists, r.Hit, r.Off, r.Len, r.W, r.H, cacheDir, note));
        }
        return rows;
    }

    private static async Task<HashSet<string>> GetColumnNamesAsync(SqliteConnection conn, string table, CancellationToken ct)
    {
        var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = table switch
        {
            "basic_files" => "PRAGMA table_info(basic_files)",
            "files" => "PRAGMA table_info(files)",
            _ => "PRAGMA table_info(thumbnails)",
        };
        using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
            cols.Add(reader.GetString(1)); // table_info column 1 = name
        return cols;
    }

    internal static string? FindColumn(HashSet<string> columns, params string[] candidates) =>
        candidates.FirstOrDefault(columns.Contains);

    private static string Q(string identifier) => "\"" + identifier.Replace("\"", "\"\"") + "\"";

    private static string? Append(string? existing, string add) => string.IsNullOrEmpty(existing) ? add : existing + "; " + add;

    private static string? FormatHitDate(object raw) =>
        raw is double or long or int or short
            ? BrowserSqliteAcquisition.FromMacAbsoluteTime(AsDouble(raw))?.ToString("O")
            : raw.ToString();

    /// <summary>The gateway §5/§9 three(+one)-state existence check — MUST use
    /// <see cref="MacDeletedCollector.CheckLiveness"/>, never <see cref="File.Exists"/>: only a
    /// PROVEN absence ("false") is reported as a deletion. A path under /Volumes/ names a file that
    /// lived on a DIFFERENT, non-boot volume this single-volume mount cannot check — "volume-not-
    /// mounted" is a weaker signal (could just be an unplugged USB drive) and must never be
    /// conflated with a same-volume deletion.</summary>
    internal static (string StillExists, string? Note) ResolveLiveness(string? sourcePath, string mountPoint)
    {
        if (string.IsNullOrEmpty(sourcePath))
            return ("undeterminable", "no source path recovered for this row");
        if (sourcePath.StartsWith("/Volumes/", StringComparison.Ordinal))
            return ("volume-not-mounted",
                "source path is under /Volumes/ (a non-boot volume) — liveness cannot be checked from " +
                "within this single-volume snapshot mount; weaker signal per gateway §5/§14, not conflated " +
                "with a same-volume deletion");
        var livePath = Path.Combine(mountPoint, sourcePath.TrimStart('/'));
        return MacDeletedCollector.CheckLiveness(livePath) switch
        {
            MacDeletedCollector.Liveness.Present => ("true", null),
            MacDeletedCollector.Liveness.ProvablyAbsent => ("false", null),
            _ => ("undeterminable",
                "live-path check was inconclusive (permission/path-length/symlink ambiguity) — not " +
                "reported as either present or deleted"),
        };
    }

    private static async Task<(byte[]? Bytes, string? Note)> ExtractThumbnailBytesAsync(QuickLookRow row, CancellationToken ct)
    {
        if (row.Offset is not (>= 0) || row.Length is not (> 0))
            return (null, "offset/length not resolvable from this row — decode skipped");
        if (row.Length.Value > MaxThumbnailBytes)
            return (null, $"declared length {row.Length:N0}B exceeds the {MaxThumbnailBytes / (1024 * 1024)}MB decode-bomb bound — decode skipped");

        var dataPath = Path.Combine(row.CacheDir, "thumbnails.data");
        if (!File.Exists(dataPath))
            return (null, "thumbnails.data missing — decode skipped");

        try
        {
            await using var fs = new FileStream(dataPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < row.Offset.Value + row.Length.Value)
                return (null, $"thumbnails.data ({fs.Length:N0}B) is shorter than offset+length ({row.Offset + row.Length:N0}B) — truncated, decode skipped");
            fs.Seek(row.Offset.Value, SeekOrigin.Begin);
            var buf = new byte[row.Length.Value];
            var read = 0;
            while (read < buf.Length)
            {
                var n = await fs.ReadAsync(buf.AsMemory(read), ct);
                if (n == 0) break;
                read += n;
            }
            return read < buf.Length ? (null, "short read from thumbnails.data — decode skipped") : (buf, null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, $"thumbnails.data read failed ({ex.GetType().Name}) — decode skipped");
        }
    }

    /// <summary>Raw-headerless-pixel-buffer decode (gateway §3: thumbnails.data holds bare bitmap
    /// bytes, no PNG/JPEG framing — <see cref="Image.Load(Stream)"/> cannot be used here at all).
    /// Pixel format (BGRA vs RGBA) is UNCONFIRMED against a real host per §3 [TK] — BGRA32 is the
    /// more-cited assumption, disclosed either way. Never throws; a decode failure leaves the base64
    /// null with a note, never a broken image, never an aborted batch.</summary>
    internal static (string? Base64, string? Note) TryDecode(byte[] bytes, long? width, long? height)
    {
        if (width is not (> 0 and <= MaxThumbnailDimension) || height is not (> 0 and <= MaxThumbnailDimension))
            return (null, "pixel dimensions not resolvable/out of bounds (gateway §3 schema [TK]) — decode skipped");
        var w = (int)width.Value;
        var h = (int)height.Value;
        if ((long)w * h * 4 != bytes.Length)
            return (null, $"declared {w}x{h} doesn't match a 32bpp buffer of {bytes.Length:N0}B — decode skipped");
        try
        {
            using var image = Image.LoadPixelData<Bgra32>(bytes, w, h);
            using var ms = new MemoryStream();
            image.SaveAsPng(ms);
            return (Convert.ToBase64String(ms.ToArray()),
                "pixel format assumed BGRA32 (gateway §3 [TK], unconfirmed against a real host — RGBA is the cited alternative)");
        }
        catch (Exception ex)
        {
            return (null, $"decode failed ({ex.GetType().Name}) — thumbnail_base64 left null, other rows unaffected");
        }
    }

    /// <summary>A cell from a seized DB coerced to a long, or null when it is not a number. Never throws:
    /// the column's declared affinity is not a guarantee about what is actually stored in the row.</summary>
    private static long? AsInt64(object? cell) => cell switch
    {
        null or DBNull => null,
        long l => l,
        int i => i,
        double d when d >= long.MinValue && d <= long.MaxValue && !double.IsNaN(d) => (long)d,
        string sv when long.TryParse(sv, out var parsed) => parsed,
        _ => null,
    };

    /// <summary>Same contract as <see cref="AsInt64"/> for a floating-point cell.</summary>
    private static double? AsDouble(object? cell) => cell switch
    {
        null or DBNull => null,
        double d => d,
        long l => l,
        int i => i,
        string sv when double.TryParse(sv, out var parsed) => parsed,
        _ => null,
    };
}
