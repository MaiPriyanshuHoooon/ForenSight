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
    private readonly string _backupDir;
    private readonly string _scratchDir;
    private readonly BackupDecryptor? _decryptor;
    private readonly string _manifestDbPath;
    private readonly PhoneEvidenceManifest? _evidence;

    public bool Encrypted => _decryptor is not null;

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
        var plistBytes = File.ReadAllBytes(manifestPlist);
        var plist = PlistReader.ParseAny(plistBytes) as Dictionary<string, object?>
            ?? throw new InvalidDataException("Manifest.plist is not a dictionary.");
        var lockdown = plist.GetValueOrDefault("Lockdown") as Dictionary<string, object?> ?? new Dictionary<string, object?>();
        var apps = (plist.GetValueOrDefault("Applications") as Dictionary<string, object?>)?.Keys.ToArray() ?? Array.Empty<string>();
        Directory.CreateDirectory(scratchDir);

        var encrypted = plist.GetValueOrDefault("IsEncrypted") is true;
        var manifestDb = Path.Combine(backupDir, "Manifest.db");
        evidence?.Add("Manifest.plist (the backup's settings and key bag)", "backup file, read as stored", Convert.ToHexString(SHA256.HashData(plistBytes)).ToLowerInvariant(),
            plistBytes.Length, evidence.StoredAs(manifestPlist), "backup settings, key bag and application list");
        if (evidence is not null && File.Exists(manifestDb))
        {
            using var stored = new FileStream(manifestDb, FileMode.Open, FileAccess.Read, FileShare.Read);
            evidence.Add("Manifest.db (the backup's file index - as stored)", "backup file, read as stored", Convert.ToHexString(SHA256.HashData(stored)).ToLowerInvariant(),
                stored.Length, evidence.StoredAs(manifestDb), "locating every other file in the backup");
        }
        if (!encrypted)
            return new IosBackup(backupDir, scratchDir, null, manifestDb, lockdown, apps, evidence);

        if (password is null)
            throw new InvalidOperationException("The backup is encrypted and no password was supplied.");
        var keybag = plist.GetValueOrDefault("BackupKeyBag") as byte[] ?? throw new InvalidDataException("Manifest.plist has no BackupKeyBag.");
        var manifestKey = plist.GetValueOrDefault("ManifestKey") as byte[] ?? throw new InvalidDataException("Manifest.plist has no ManifestKey.");
        var decryptor = BackupDecryptor.Unlock(keybag, password); // CryptographicException here = wrong password
        var plainDb = Path.Combine(scratchDir, "Manifest.db");
        using var plainHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long plainLength;
        try
        {
            // streamed: a real Manifest.db is hundreds of MB, and the whole thing never sits in memory
            using var input = new FileStream(manifestDb, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var output = new FileStream(plainDb, FileMode.Create, FileAccess.Write, FileShare.None);
            plainLength = BackupDecryptor.DecryptCbcTo(decryptor.UnwrapKey(manifestKey), input, output, plainHash);
        }
        catch (System.Security.Cryptography.CryptographicException ex)
        {
            // The password already opened the keybag, so a failure past it is damage, not a wrong password.
            throw new InvalidDataException("Manifest.db could not be decrypted although the password opened the keybag: " + ex.Message, ex);
        }
        evidence?.Add("Manifest.db (the backup's file index)", "decrypted copy (what ForenSight read)", Convert.ToHexString(plainHash.GetHashAndReset()).ToLowerInvariant(),
            plainLength, evidence.StoredAs(manifestDb), "locating every other file in the backup");
        return new IosBackup(backupDir, scratchDir, decryptor, plainDb, lockdown, apps, evidence);
    }

    /// <summary>Relative paths of the files in <paramref name="domain"/> under <paramref name="prefix"/> (names only, nothing is decrypted).</summary>
    public List<string> List(string domain, string prefix)
    {
        var list = new List<string>();
        using var conn = OpenReadOnly(_manifestDbPath);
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

    /// <summary>File count per domain (regular files only), read once from Manifest.db; nothing is decrypted.</summary>
    public Dictionary<string, int> DomainFileCounts()
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        using var conn = OpenReadOnly(_manifestDbPath);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT domain, COUNT(*) FROM Files WHERE flags = 1 AND domain IS NOT NULL GROUP BY domain";
        using var r = cmd.ExecuteReader();
        while (r.Read())
            counts[r.GetString(0)] = (int)r.GetInt64(1);
        return counts;
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> _walApplied = new();

    /// <summary>True when a write-ahead log came with this extracted database and was folded into the scratch copy.</summary>
    public bool WalApplied(string extractedPath) => _walApplied.ContainsKey(extractedPath);

    /// <summary>A decrypted copy of <paramref name="domain"/>/<paramref name="relativePath"/>, or null when the
    /// backup does not hold it. Streamed (a chunk at a time, hashed as it goes), so a large database never sits whole in memory. If the Manifest also holds
    /// "&lt;path&gt;-wal", that log is extracted beside the scratch copy and checkpointed into it (scratch only; the backup is never touched).</summary>
    public string? Extract(string domain, string relativePath, string usedFor = "backup read")
    {
        var target = ExtractCore(domain, relativePath, usedFor, null);
        if (target is null || relativePath.EndsWith("-wal", StringComparison.Ordinal) || relativePath.EndsWith("-shm", StringComparison.Ordinal))
            return target;
        var wal = ExtractCore(domain, relativePath + "-wal", usedFor + " (write-ahead log)", target + "-wal");
        if (wal is not null && new FileInfo(wal).Length > 0)
        {
            try
            {
                using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = target, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
                conn.Open();
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "PRAGMA trusted_schema = OFF; PRAGMA wal_checkpoint(TRUNCATE);";
                cmd.ExecuteNonQuery();
                _walApplied[target] = true;
            }
            catch (SqliteException) { /* an unreadable log leaves the main file as stored */ }
        }
        return target;
    }

    private string? ExtractCore(string domain, string relativePath, string usedFor, string? targetPath)
    {
        string? fileId = null;
        byte[]? record = null;
        using (var conn = OpenReadOnly(_manifestDbPath))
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
        using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var output = new FileStream(target, FileMode.Create, FileAccess.Write, FileShare.None))
            length = _decryptor is not null && record is not null ? _decryptor.DecryptFileTo(input, record, output, hash) : CopyHashed(input, output, hash);
        _evidence?.Add($"{domain}/{relativePath}", record is not null && _decryptor is not null ? "decrypted copy (what ForenSight read)" : "stored copy (what ForenSight read; not decrypted)",
            Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant(), length, _evidence.StoredAs(source), usedFor);
        return target;
    }

    private static long CopyHashed(Stream input, Stream output, IncrementalHash hash)
    {
        var buf = new byte[1 << 20];
        long total = 0;
        int r;
        while ((r = input.Read(buf, 0, buf.Length)) > 0)
        {
            output.Write(buf, 0, r);
            hash.AppendData(buf.AsSpan(0, r));
            total += r;
        }
        return total;
    }

    /// <summary>The longest any one phone database may be read for. A real sms.db of years of messages reads in seconds.</summary>
    internal static TimeSpan QueryBudget { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Read-only connection with no pooling (so the handle closes and the scratch copy can be purged) and
    /// <c>trusted_schema</c> off. Every phone database is opened through here.
    ///
    /// A phone database is hostile input: pure SQL (a recursive CTE behind a view) can run forever, and
    /// <c>trusted_schema</c> does not stop it. So every statement on the connection runs under a time budget
    /// enforced by SQLite's progress handler; past it, or once <paramref name="ct"/> fires, SQLite interrupts
    /// the statement and the read fails (disclosed per database), never the scan.</summary>
    public static SqliteConnection OpenReadOnly(string path, CancellationToken ct = default, TimeSpan? budget = null)
    {
        var conn = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false,
        }.ToString());
        conn.Open();
        var deadline = System.Diagnostics.Stopwatch.StartNew();
        var limit = budget ?? QueryBudget;
        SQLitePCL.raw.sqlite3_progress_handler(conn.Handle, 10_000,
            _ => deadline.Elapsed > limit || ct.IsCancellationRequested ? 1 : 0, null);
        // The databases come from the phone: no view or trigger in them may call an application-defined or
        // side-effecting function (SQLite's own defence against a hostile schema).
        using (var pragma = conn.CreateCommand())
        {
            pragma.CommandText = "PRAGMA trusted_schema = OFF;";
            pragma.ExecuteNonQuery();
        }
        return conn;
    }
}
