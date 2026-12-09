using ForenSight.Modules.Common;
using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>Shared reads for the OS-category backup files (SIM, setup history, Bluetooth, radios): one capped property-list load that reports instead of throwing.</summary>
internal static class IosOsFiles
{
    /// <summary>The file as a dictionary, or null with <paramref name="notes"/> saying why (not in the backup, over the cap, not a dictionary, unreadable).</summary>
    internal static Dictionary<string, object?>? Plist(IosBackup backup, string domain, string path, string label, List<string> notes)
    {
        if (backup.Extract(domain, path, label) is not { } file)
        {
            notes.Add($"{Path.GetFileName(path)}: not in the backup");
            return null;
        }
        try
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(stream, IosBackup.PlistCap)) is Dictionary<string, object?> root)
                return root;
            notes.Add($"{Path.GetFileName(path)}: not a dictionary, not parsed");
        }
        catch (InvalidDataException ex) when (ex.Message.Contains("size cap", StringComparison.Ordinal))
        {
            notes.Add($"{Path.GetFileName(path)}: larger than the {IosBackup.PlistCap / (1024 * 1024)} MiB size cap, not read");
        }
        catch (InvalidDataException ex)
        {
            notes.Add($"{Path.GetFileName(path)}: not a valid property list ({ex.Message}), not parsed");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            notes.Add($"{Path.GetFileName(path)}: unreadable ({ex.GetType().Name})");
        }
        return null;
    }

    /// <summary>A read-only connection on the extracted copy (write-ahead log applied), or null with a note when the file is absent or not SQLite.</summary>
    internal static SqliteConnection? Database(IosBackup backup, string domain, string path, string label, List<string> notes, CancellationToken ct)
    {
        if (backup.Extract(domain, path, label, applyWal: true, ct) is not { } file)
        {
            notes.Add($"{Path.GetFileName(path)}: not in the backup");
            return null;
        }
        try { return IosBackup.OpenReadOnly(file, ct); }
        catch (SqliteException ex)
        {
            notes.Add($"{Path.GetFileName(path)}: not readable as SQLite (error {ex.SqliteErrorCode})");
            return null;
        }
    }

    internal static string? Text(object? value) => value switch { string s when s.Length > 0 => s, byte[] b when b.Length > 0 => System.Text.Encoding.UTF8.GetString(b), _ => null };

    internal static string? Cell(SqliteDataReader r, int i) =>
        r.IsDBNull(i) ? null : r.GetValue(i) switch { byte[] b => System.Text.Encoding.UTF8.GetString(b), var v => Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) } is { Length: > 0 } s ? s : null;

    internal static double? Num(SqliteDataReader r, int i) =>
        r.IsDBNull(i) ? null : r.GetValue(i) switch { long l => l, double d => d, string s when double.TryParse(s, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var d) => d, _ => null };
}
