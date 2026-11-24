namespace ForenSight.Modules.Linux;

/// <summary>
/// Minimal INI-style parser shared by systemd unit files (docs/decisions/filesystem-system-artifacts.md
/// §1.3 "Persistence" row — <c>*.service</c> is plain INI, not XML/binary) and XDG autostart
/// <c>*.desktop</c> files (the same INI shape per the freedesktop.org Desktop Entry Specification).
/// Stdlib string parsing only — no PackageReference, this format is not worth a dependency.
///
/// Supports: <c>[Section]</c> headers, <c>key=value</c> pairs, <c>;</c>/<c>#</c> full-line comments,
/// blank lines skipped, and systemd's documented trailing-backslash line continuation (the continued
/// line's text is folded onto the prior value with a single joining space). A repeated key within a
/// section keeps the LAST occurrence (matches systemd's own override semantics for repeated
/// directives). Malformed lines (no <c>=</c>, no <c>[...]</c>) are silently skipped — this is a
/// Live-tier best-effort read, not a strict systemd-config-parser reimplementation, and it never
/// throws on hostile/malformed input (§4.3 — every unit/desktop file here is attacker-controlled
/// seized-device data).
/// </summary>
internal static class LinuxIniParser
{
    /// <summary>Section name "" (empty string) holds any key=value pairs that appear before the
    /// first [Section] header — not expected in valid unit/desktop files, but never thrown on.</summary>
    public static Dictionary<string, Dictionary<string, string>> Parse(IEnumerable<string> lines)
    {
        var result = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        var section = "";
        result[section] = new Dictionary<string, string>(StringComparer.Ordinal);
        string? pendingKey = null;
        var pendingValue = new System.Text.StringBuilder();

        void Flush()
        {
            if (pendingKey is not null)
                result[section][pendingKey] = pendingValue.ToString().Trim();
            pendingKey = null;
            pendingValue.Clear();
        }

        foreach (var raw in lines)
        {
            var line = raw.TrimEnd('\r');

            if (pendingKey is not null)
            {
                var cont = line.TrimEnd();
                var continues = cont.EndsWith('\\');
                pendingValue.Append(' ').Append(continues ? cont[..^1].Trim() : cont.Trim());
                if (!continues)
                    Flush();
                continue;
            }

            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#') || trimmed.StartsWith(';'))
                continue;
            if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length >= 2)
            {
                section = trimmed[1..^1];
                result.TryAdd(section, new Dictionary<string, string>(StringComparer.Ordinal));
                continue;
            }

            var eq = trimmed.IndexOf('=');
            if (eq <= 0)
                continue; // no key — skip, best-effort

            var key = trimmed[..eq].Trim();
            var value = trimmed[(eq + 1)..];
            if (value.TrimEnd().EndsWith('\\'))
            {
                pendingKey = key;
                pendingValue.Clear();
                pendingValue.Append(value.TrimEnd()[..^1].Trim());
            }
            else
            {
                result[section][key] = value.Trim();
            }
        }
        Flush();
        return result;
    }
}
