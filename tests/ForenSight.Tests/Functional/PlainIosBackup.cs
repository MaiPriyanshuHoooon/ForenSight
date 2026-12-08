using System.Security.Cryptography;
using System.Text;
using ForenSight.Modules.Mobile.Ios;
using Microsoft.Data.Sqlite;

namespace ForenSight.Tests.Functional;

/// <summary>A synthetic UNENCRYPTED iPhone backup folder (Manifest.plist, Manifest.db, hashed payload files) for the OS-category readers. Synthetic bytes only.</summary>
internal sealed class PlainIosBackup : IDisposable
{
    private readonly TempDirectory _dir = new();
    public string Root => Path.Combine(_dir.Path, "backup");
    public string Scratch => Path.Combine(_dir.Path, "scratch");

    public static PlainIosBackup Create(params (string Domain, string Path, byte[] Bytes)[] files)
    {
        var b = new PlainIosBackup();
        Directory.CreateDirectory(b.Root);
        var db = Path.Combine(b._dir.Path, "Manifest.db");
        using (var conn = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            conn.Open();
            Exec(conn, "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)");
            foreach (var (domain, rel, bytes) in files)
            {
                var id = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(domain + "-" + rel))).ToLowerInvariant();
                Directory.CreateDirectory(Path.Combine(b.Root, id[..2]));
                File.WriteAllBytes(Path.Combine(b.Root, id[..2], id), bytes);
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "INSERT INTO Files VALUES ($i, $d, $p, 1, NULL)";
                cmd.Parameters.AddWithValue("$i", id);
                cmd.Parameters.AddWithValue("$d", domain);
                cmd.Parameters.AddWithValue("$p", rel);
                cmd.ExecuteNonQuery();
            }
        }
        File.Copy(db, Path.Combine(b.Root, "Manifest.db"));
        File.WriteAllText(Path.Combine(b.Root, "Manifest.plist"),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>IsEncrypted</key><false/><key>Lockdown</key><dict/><key>Applications</key><dict/></dict></plist>");
        return b;
    }

    public IosBackup Open() => IosBackup.Open(Root, null, Scratch);

    /// <summary>An XML property list whose root dictionary holds <paramref name="body"/> (key/value elements).</summary>
    public static byte[] Plist(string body) =>
        Encoding.UTF8.GetBytes($"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>{body}</dict></plist>");

    /// <summary>A small SQLite file built by <paramref name="sql"/>, as bytes.</summary>
    public static byte[] Sqlite(string sql)
    {
        using var t = new TempDirectory();
        var path = Path.Combine(t.Path, "f.db");
        using (var c = new SqliteConnection($"Data Source={path};Pooling=False"))
        {
            c.Open();
            Exec(c, sql);
        }
        return File.ReadAllBytes(path);
    }

    /// <summary>A SQLite file path inside <paramref name="dir"/> built by <paramref name="sql"/>.</summary>
    public static string SqliteFile(string dir, string name, string sql)
    {
        var path = Path.Combine(dir, name);
        using var c = new SqliteConnection($"Data Source={path};Pooling=False");
        c.Open();
        Exec(c, sql);
        return path;
    }

    private static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        _dir.Dispose();
    }
}
