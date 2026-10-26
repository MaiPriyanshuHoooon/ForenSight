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

    public bool Encrypted => _decryptor is not null;

    /// <summary>Manifest.plist's <c>Lockdown</c> dictionary (ProductType, ProductVersion, SerialNumber…).</summary>
    public IReadOnlyDictionary<string, object?> Lockdown { get; }

    /// <summary>Manifest.plist's <c>Applications</c> keys — bundle ids whose data is in the backup.</summary>
    public IReadOnlyList<string> BackedUpApplications { get; }

    private IosBackup(string backupDir, string scratchDir, BackupDecryptor? decryptor, string manifestDbPath,
        IReadOnlyDictionary<string, object?> lockdown, IReadOnlyList<string> apps)
    {
        _backupDir = backupDir;
        _scratchDir = scratchDir;
        _decryptor = decryptor;
        _manifestDbPath = manifestDbPath;
        Lockdown = lockdown;
        BackedUpApplications = apps;
    }

    /// <summary>Opens a backup. <paramref name="password"/> is required for an encrypted one; a wrong password
    /// throws <see cref="System.Security.Cryptography.CryptographicException"/>.</summary>
    public static IosBackup Open(string backupDir, string? password, string scratchDir)
    {
        var plist = PlistReader.ParseAny(File.ReadAllBytes(Path.Combine(backupDir, "Manifest.plist"))) as Dictionary<string, object?>
            ?? throw new InvalidDataException("Manifest.plist is not a dictionary.");
        var lockdown = plist.GetValueOrDefault("Lockdown") as Dictionary<string, object?> ?? new Dictionary<string, object?>();
        var apps = (plist.GetValueOrDefault("Applications") as Dictionary<string, object?>)?.Keys.ToArray() ?? Array.Empty<string>();
        Directory.CreateDirectory(scratchDir);

        var encrypted = plist.GetValueOrDefault("IsEncrypted") is true;
        var manifestDb = Path.Combine(backupDir, "Manifest.db");
        if (!encrypted)
            return new IosBackup(backupDir, scratchDir, null, manifestDb, lockdown, apps);

        if (password is null)
            throw new InvalidOperationException("The backup is encrypted and no password was supplied.");
        var keybag = plist.GetValueOrDefault("BackupKeyBag") as byte[] ?? throw new InvalidDataException("Manifest.plist has no BackupKeyBag.");
        var manifestKey = plist.GetValueOrDefault("ManifestKey") as byte[] ?? throw new InvalidDataException("Manifest.plist has no ManifestKey.");
        var decryptor = BackupDecryptor.Unlock(keybag, password); // CryptographicException here = wrong password
        var plainDb = Path.Combine(scratchDir, "Manifest.db");
        byte[] plain;
        try { plain = decryptor.DecryptManifestDb(manifestKey, File.ReadAllBytes(manifestDb)); }
        catch (System.Security.Cryptography.CryptographicException ex)
        {
            // The password already opened the keybag, so a failure past it is damage, not a wrong password.
            throw new InvalidDataException("Manifest.db could not be decrypted although the password opened the keybag: " + ex.Message, ex);
        }
        File.WriteAllBytes(plainDb, plain);
        return new IosBackup(backupDir, scratchDir, decryptor, plainDb, lockdown, apps);
    }

    /// <summary>A decrypted copy of <paramref name="domain"/>/<paramref name="relativePath"/>, or null when the
    /// backup does not hold it.</summary>
    public string? Extract(string domain, string relativePath)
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
        var bytes = File.ReadAllBytes(source);
        if (_decryptor is not null && record is not null)
            bytes = _decryptor.DecryptFile(bytes, record);
        var target = Path.Combine(_scratchDir, fileId + Path.GetExtension(relativePath));
        File.WriteAllBytes(target, bytes);
        return target;
    }

    /// <summary>Read-only connection with no pooling (so the handle closes and the scratch copy can be purged) and
    /// <c>trusted_schema</c> off. Every phone database is opened through here.</summary>
    public static SqliteConnection OpenReadOnly(string path)
    {
        var conn = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false,
        }.ToString());
        conn.Open();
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
