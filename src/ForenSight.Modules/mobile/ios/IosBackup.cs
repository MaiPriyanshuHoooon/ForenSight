using System.Security.Cryptography;
using ForenSight.Modules.Common;
using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// One iPhone backup folder as idevicebackup2 writes it (<c>Manifest.plist</c>, <c>Manifest.db</c>,
/// <c>&lt;xx&gt;/&lt;fileID&gt;</c>). Finds a file by its domain + relative path in Manifest.db and hands back a
/// decrypted copy in the run's scratch folder. The backup folder itself is only ever read.
/// </summary>
internal sealed class IosBackup
{
    /// <summary>The largest property list read whole into memory (a real one is KBs; a planted one must not force a huge allocation).</summary>
    internal const long PlistCap = 16 * 1024 * 1024;

    private readonly string _backupDir;
    private readonly string _scratchDir;
    private readonly BackupDecryptor? _decryptor;
    private readonly string _manifestDbPath;
    private readonly PhoneEvidenceManifest? _evidence;

    public bool Encrypted => _decryptor is not null;

    internal BackupDecryptor? Decryptor => _decryptor;

    /// <summary>Manifest.plist's <c>Lockdown</c> dictionary (ProductType, ProductVersion, SerialNumber…).</summary>
    public IReadOnlyDictionary<string, object?> Lockdown { get; }

    /// <summary>Manifest.plist's <c>Applications</c> keys — bundle ids whose data is in the backup.</summary>
    public IReadOnlyList<string> BackedUpApplications { get; }

    private IosBackup(string backupDir, string scratchDir, BackupDecryptor? decryptor, string manifestDbPath,
        IReadOnlyDictionary<string, object?> lockdown, IReadOnlyList<string> apps, PhoneEvidenceManifest? evidence)
    {
        _evidence = evidence;
        _backupDir = backupDir;
        _scratchDir = scratchDir;
        _decryptor = decryptor;
        _manifestDbPath = manifestDbPath;
        Lockdown = lockdown;
        BackedUpApplications = apps;
    }

    /// <summary>Opens a backup. <paramref name="password"/> is required for an encrypted one; a wrong password
    /// throws <see cref="System.Security.Cryptography.CryptographicException"/>.</summary>
    public static IosBackup Open(string backupDir, string? password, string scratchDir, PhoneEvidenceManifest? evidence = null)
    {
        var manifestPlist = Path.Combine(backupDir, "Manifest.plist");
        byte[] plistBytes;
        try
        {
            using var plistStream = UnlockedFileReader.OpenRegular(manifestPlist);
            plistBytes = BoundedFileReader.ReadAllBytesCapped(plistStream, PlistCap);
        }
        catch (InvalidDataException)
        {
            throw new InvalidDataException($"Manifest.plist is larger than the {PlistCap / (1024 * 1024)} MiB size cap for a backup property list — not read.");
        }
        var plist = PlistReader.ParseAny(plistBytes) as Dictionary<string, object?>
            ?? throw new InvalidDataException("Manifest.plist is not a dictionary.");
        var lockdown = plist.GetValueOrDefault("Lockdown") as Dictionary<string, object?> ?? new Dictionary<string, object?>();
        var apps = (plist.GetValueOrDefault("Applications") as Dictionary<string, object?>)?.Keys.ToArray() ?? Array.Empty<string>();
        Directory.CreateDirectory(scratchDir);

        var encrypted = plist.GetValueOrDefault("IsEncrypted") is true;
        var manifestDb = Path.Combine(backupDir, "Manifest.db");
        evidence?.Add("Manifest.plist (the backup's settings and key bag)", "backup file, read as stored", Convert.ToHexString(SHA256.HashData(plistBytes)).ToLowerInvariant(),
            plistBytes.Length, evidence.StoredAs(manifestPlist), "backup settings, key bag and application list");
        if (!encrypted)
        {
            if (!File.Exists(manifestDb))
                return new IosBackup(backupDir, scratchDir, null, manifestDb, lockdown, apps, evidence);
            // SQLite opens only this scratch copy, made through the vetted handle (symlink/FIFO/device refused), never the backup's Manifest.db by name; hashed only for an evidence manifest.
            var copy = Path.Combine(scratchDir, "Manifest.db");
            using var storedHash = evidence is null ? null : IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long storedLength;
            using (var stored = UnlockedFileReader.OpenRegular(manifestDb))
            using (var output = new FileStream(copy, FileMode.Create, FileAccess.Write, FileShare.None))
                storedLength = BackupDecryptor.CopyHashed(stored, output, storedHash);
            evidence?.Add("Manifest.db (the backup's file index - as stored)", "backup file, read as stored", Convert.ToHexString(storedHash!.GetHashAndReset()).ToLowerInvariant(),
                storedLength, evidence.StoredAs(manifestDb), "locating every other file in the backup");
            return new IosBackup(backupDir, scratchDir, null, copy, lockdown, apps, evidence);
        }
        if (evidence is not null && File.Exists(manifestDb))
        {
            using var stored = UnlockedFileReader.OpenRegular(manifestDb);
            evidence.Add("Manifest.db (the backup's file index - as stored)", "backup file, read as stored", Convert.ToHexString(SHA256.HashData(stored)).ToLowerInvariant(),
                stored.Length, evidence.StoredAs(manifestDb), "locating every other file in the backup");
        }

        if (password is null)
            throw new InvalidOperationException("The backup is encrypted and no password was supplied.");
        var keybag = plist.GetValueOrDefault("BackupKeyBag") as byte[] ?? throw new InvalidDataException("Manifest.plist has no BackupKeyBag.");
        var manifestKey = plist.GetValueOrDefault("ManifestKey") as byte[] ?? throw new InvalidDataException("Manifest.plist has no ManifestKey.");
        var decryptor = BackupDecryptor.Unlock(keybag, password); // CryptographicException here = wrong password
        var plainDb = Path.Combine(scratchDir, "Manifest.db");
        using var plainHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long plainLength;
        var decrypted = false;
        try
        {
            // streamed: a real Manifest.db is hundreds of MB, and the whole thing never sits in memory
            using var input = UnlockedFileReader.OpenRegular(manifestDb);
            using var output = new FileStream(plainDb, FileMode.Create, FileAccess.Write, FileShare.None);
            plainLength = BackupDecryptor.DecryptCbcTo(decryptor.UnwrapKey(manifestKey), input, output, plainHash);
            decrypted = true;
        }
        catch (System.Security.Cryptography.CryptographicException ex)
        {
            // The password already opened the keybag, so a failure past it is damage, not a wrong password.
            throw new InvalidDataException("Manifest.db could not be decrypted although the password opened the keybag: " + ex.Message, ex);
        }
        finally
        {
            if (!decrypted)
                TryDelete(plainDb); // no partial plaintext is left in scratch
        }
        evidence?.Add("Manifest.db (the backup's file index)", "decrypted copy (what ForenSight read)", Convert.ToHexString(plainHash.GetHashAndReset()).ToLowerInvariant(),
            plainLength, evidence.StoredAs(manifestDb), "locating every other file in the backup");
        return new IosBackup(backupDir, scratchDir, decryptor, plainDb, lockdown, apps, evidence);
    }

    /// <summary>Relative paths of the files in <paramref name="domain"/> under <paramref name="prefix"/> (names only, nothing is decrypted).</summary>
    public List<string> List(string domain, string prefix)
    {
        var list = new List<string>();
        using var conn = OpenReadOnly(_manifestDbPath, immutable: true);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT relativePath FROM Files WHERE domain = $d AND flags = 1 AND substr(relativePath, 1, $n) = $p ORDER BY relativePath";
        cmd.Parameters.AddWithValue("$d", domain);
        cmd.Parameters.AddWithValue("$p", prefix);
        cmd.Parameters.AddWithValue("$n", prefix.Length);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(r.GetString(0));
        return list;
    }

    /// <summary>One backup file's phone path (relative to its domain), recorded size and times, from Manifest.db alone (nothing is decrypted).</summary>
    internal sealed record Entry(string RelativePath, long? Size, string? ModifiedUtc, string? CreatedUtc);

    /// <summary>Like <see cref="List"/>, with the size and times Manifest.db records for each file.</summary>
    public List<Entry> ListEntries(string domain, string prefix)
    {
        var list = new List<Entry>();
        using var conn = OpenReadOnly(_manifestDbPath, immutable: true);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT relativePath, file FROM Files WHERE domain = $d AND flags = 1 AND substr(relativePath, 1, $n) = $p ORDER BY relativePath";
        cmd.Parameters.AddWithValue("$d", domain);
        cmd.Parameters.AddWithValue("$p", prefix);
        cmd.Parameters.AddWithValue("$n", prefix.Length);
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            long? size = null; string? modified = null, created = null;
            try
            {
                if (!r.IsDBNull(1))
                {
                    var (sz, m, b) = BackupDecryptor.ReadFileTimes((byte[])r.GetValue(1));
                    (size, modified, created) = (sz, PhoneFacts.FromUnixSeconds(m), PhoneFacts.FromUnixSeconds(b));
                }
            }
            catch (InvalidDataException) { /* a record that is not a readable MBFile still lists by name */ }
            list.Add(new Entry(r.GetString(0), size, modified, created));
        }
        return list;
    }

    /// <summary>File count per domain (regular files only), read once from Manifest.db; nothing is decrypted.</summary>
    public Dictionary<string, int> DomainFileCounts()
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        using var conn = OpenReadOnly(_manifestDbPath, immutable: true);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT domain, COUNT(*) FROM Files WHERE flags = 1 AND domain IS NOT NULL GROUP BY domain";
        using var r = cmd.ExecuteReader();
        while (r.Read())
            counts[r.GetString(0)] = (int)r.GetInt64(1);
        return counts;
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _walNotes = new();

    /// <summary>What happened to a write-ahead log that came with this extracted database ("write-ahead log applied", "...0 frames applied", "...unreadable..."), or null when none came.</summary>
    public string? WalNote(string extractedPath) => _walNotes.GetValueOrDefault(extractedPath);

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _sizeNotes = new();

    /// <summary>Set when the Manifest.db recorded size disagreed with the decrypted length (the file changed during the backup) or the padding was invalid; null otherwise.</summary>
    public string? SizeNote(string extractedPath) => _sizeNotes.GetValueOrDefault(extractedPath);

    /// <summary>Files with a stale recorded size or invalid padding, counted across every extraction so far.</summary>
    public int SizeMismatchCount => _sizeNotes.Count;

    private static void TryDelete(string path)
    {
        try { File.Delete(path); }
        catch (IOException) { /* scratch is purged at the end of the run anyway */ }
        catch (UnauthorizedAccessException) { }
    }

    private sealed record Extracted(string Path, string Sha256, long Length, string StoredAs, string Label);

    /// <summary>A decrypted copy of <paramref name="domain"/>/<paramref name="relativePath"/>, or null when the
    /// backup does not hold it. Streamed (a chunk at a time, hashed as it goes), so a large database never sits whole in memory. With <paramref name="applyWal"/>, a
    /// "&lt;path&gt;-wal" in the same domain is extracted beside the scratch copy and checkpointed into it (scratch only; the backup is never touched); a log that cannot be
    /// read or applies nothing leaves the main file as stored, and <see cref="WalNote"/> says so.</summary>
    public string? Extract(string domain, string relativePath, string usedFor = "backup read", bool applyWal = false, CancellationToken ct = default)
    {
        var main = ExtractCore(domain, relativePath, usedFor, null);
        if (main is null)
            return null;
        var applied = false;
        if (applyWal)
        {
            var wal = main.Path + "-wal";
            var shm = main.Path + "-shm";
            try
            {
                if (ExtractCore(domain, relativePath + "-wal", usedFor + " (write-ahead log)", wal) is { } log)
                {
                    _evidence?.Add($"{domain}/{relativePath}-wal", log.Label, log.Sha256, log.Length, log.StoredAs, usedFor + " (write-ahead log)");
                    if (log.Length > 0)
                    {
                        applied = Checkpoint(main.Path, ct, out var frames);
                        _walNotes[main.Path] = applied ? $"write-ahead log applied ({frames:N0} frame{(frames == 1 ? "" : "s")})" : "write-ahead log present, 0 frames applied";
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _walNotes[main.Path] = "write-ahead log present but unreadable — main file parsed as stored";
            }
            if (!applied)
            {
                TryDelete(wal);
                TryDelete(shm); // otherwise a later read-only open would retry the log
            }
        }
        if (applied)
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using var after = UnlockedFileReader.OpenRegular(main.Path);
            var length = BackupDecryptor.CopyHashed(after, Stream.Null, hash);
            _evidence?.Add($"{domain}/{relativePath}", "decrypted copy, before write-ahead log", main.Sha256, main.Length, main.StoredAs, usedFor);
            _evidence?.Add($"{domain}/{relativePath}", "decrypted copy (what ForenSight read; main + write-ahead log)", Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant(), length, main.StoredAs, usedFor);
        }
        else
            _evidence?.Add($"{domain}/{relativePath}", main.Label, main.Sha256, main.Length, main.StoredAs, usedFor);
        return main.Path;
    }

    /// <summary>Folds the log into the scratch copy. True only when frames were really moved (busy 0, log and checkpointed above 0); a database in rollback mode answers 0|-1|-1.</summary>
    private static bool Checkpoint(string target, CancellationToken ct, out long frames)
    {
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = target, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
        conn.Open();
        SqliteGuard.Apply(conn, ct);
        using var cmd = conn.CreateCommand();
        // The checkpoint overwrites older page versions in the scratch copy; any future deleted-row carving must read the log before this runs.
        // PASSIVE reports the frames in the log and the frames moved (TRUNCATE reports 0 once it has emptied the log); the TRUNCATE after it leaves no log behind.
        cmd.CommandText = "PRAGMA wal_checkpoint(PASSIVE);";
        long busy = -1, log = -1, done = -1;
        using (var r = cmd.ExecuteReader())
            if (r.Read())
            {
                busy = r.GetInt64(0);
                log = r.GetInt64(1);
                done = r.GetInt64(2);
            }
        frames = done;
        if (busy == 0 && log > 0 && done > 0)
        {
            cmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
            cmd.ExecuteNonQuery();
            return true;
        }
        return false;
    }

    private Extracted? ExtractCore(string domain, string relativePath, string usedFor, string? targetPath)
    {
        string? fileId = null;
        byte[]? record = null;
        using (var conn = OpenReadOnly(_manifestDbPath, immutable: true))
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT fileID, file FROM Files WHERE domain = $d AND relativePath = $p AND flags = 1 LIMIT 1";
            cmd.Parameters.AddWithValue("$d", domain);
            cmd.Parameters.AddWithValue("$p", relativePath);
            using var r = cmd.ExecuteReader();
            if (r.Read())
            {
                fileId = r.GetString(0);
                record = r.IsDBNull(1) ? null : (byte[])r.GetValue(1);
            }
        }
        if (fileId is null || fileId.Length < 2 || !fileId.All(Uri.IsHexDigit))
            return null;
        var source = Path.Combine(_backupDir, fileId[..2], fileId);
        if (!File.Exists(source))
            return null;
        var target = targetPath ?? Path.Combine(_scratchDir, fileId + Path.GetExtension(relativePath));
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long length;
        var done = false;
        try
        {
            using var input = UnlockedFileReader.OpenRegular(source);
            using var output = new FileStream(target, FileMode.Create, FileAccess.Write, FileShare.None);
            length = _decryptor is not null && record is not null ? _decryptor.DecryptFileTo(input, record, output, hash, msg => _sizeNotes[target] = msg) : BackupDecryptor.CopyHashed(input, output, hash);
            done = true;
        }
        finally
        {
            if (!done)
                TryDelete(target); // a failed decrypt leaves no partial plaintext in scratch
        }
        return new Extracted(target, Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant(), length, _evidence?.StoredAs(source) ?? source,
            record is not null && _decryptor is not null ? "decrypted copy (what ForenSight read)" : "stored copy (what ForenSight read; not decrypted)");
    }

    /// <summary>Read-only connection with no pooling (so the handle closes and the scratch copy can be purged) and
    /// <c>trusted_schema</c> off. Every phone database is opened through here.
    ///
    /// A phone database is hostile input: pure SQL (a recursive CTE behind a view) can run forever, and
    /// <c>trusted_schema</c> does not stop it. So every statement on the connection runs under a time budget
    /// enforced by SQLite's progress handler; past it, or once <paramref name="ct"/> fires, SQLite interrupts
    /// the statement and the read fails (disclosed per database), never the scan.</summary>
    public static SqliteConnection OpenReadOnly(string path, CancellationToken ct = default, TimeSpan? budget = null, bool immutable = false)
    {
        // immutable=1: SQLite never reads the stored Manifest.db-journal and never creates a -shm beside the evidence.
        var conn = new SqliteConnection(immutable
            ? SqliteGuard.ImmutableConnectionString(path)
            : new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        conn.Open();
        SqliteGuard.Apply(conn, ct, budget);
        return conn;
    }
}
