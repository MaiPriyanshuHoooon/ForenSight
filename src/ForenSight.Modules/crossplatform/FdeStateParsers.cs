using System.Text.RegularExpressions;

namespace ForenSight.Modules.Crossplatform;

/// <summary>One parsed BitLocker volume from <c>manage-bde -status</c> output.</summary>
internal readonly record struct BitLockerVolumeState(
    string Volume, string? ConversionStatus, string? ProtectionStatus, string? EncryptionMethod, bool Active);

/// <summary>One parsed APFS volume from <c>diskutil apfs list</c>. <c>Locked</c> is null when the
/// line has no "(Locked)"/"(Unlocked)" suffix (i.e. not applicable).</summary>
internal readonly record struct ApfsVolumeState(string Name, bool FileVault, bool? Locked = null);

/// <summary>One parsed LUKS device from <c>lsblk -f</c>.</summary>
internal readonly record struct LuksDeviceState(string Device, string FsType);

/// <summary>
/// PURE parsers for the per-OS FDE-state command output (docs/decisions/encryption-fde.md §9.1).
/// Deliberately separated from <see cref="EncryptionDetectionModule"/>'s spawn/orchestration so the
/// parsing can be unit-tested against RECORDED synthetic command output — the Windows/Linux paths
/// are built to spec and validated against fixtures (dev host is macOS; never fabricate a real-
/// Windows/Linux run). Every parser tolerates truncated/garbage input by yielding what it can,
/// never throwing.
/// </summary>
internal static class FdeStateParsers
{
    public static (bool On, string Raw) ParseFdesetupStatus(string output)
    {
        var raw = output.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0) ?? "";
        var on = output.Contains("FileVault is On", StringComparison.OrdinalIgnoreCase);
        return (on, raw);
    }

    public static IReadOnlyList<ApfsVolumeState> ParseDiskutilApfs(string output)
    {
        var volumes = new List<ApfsVolumeState>();
        string? currentName = null;

        // ponytail: trusts diskutil's line prefixes ("Name:"/"FileVault:") — a volume NAME
        // containing a newline + "FileVault: Yes" could in theory inject a forged pairing, but
        // diskutil emits a fixed indented layout and macOS volume names can't contain newlines, so
        // the FileVault verdict here is corroborated by fdesetup's separate system-level answer.
        // Upgrade to `diskutil apfs list -plist` + BinaryPlist parsing if forgery ever matters.
        foreach (var line in output.Split('\n'))
        {
            var trimmed = line.Trim();
            // "Name:                      Macintosh HD (Case-insensitive)" — take up to the "("
            if (trimmed.StartsWith("Name:", StringComparison.OrdinalIgnoreCase))
            {
                var value = trimmed["Name:".Length..].Trim();
                var paren = value.IndexOf('(');
                currentName = (paren > 0 ? value[..paren] : value).Trim();
            }
            else if (trimmed.StartsWith("FileVault:", StringComparison.OrdinalIgnoreCase))
            {
                var value = trimmed["FileVault:".Length..].Trim();
                var yes = value.StartsWith("Yes", StringComparison.OrdinalIgnoreCase);
                bool? locked = value.Contains("(Locked)", StringComparison.OrdinalIgnoreCase) ? true
                    : value.Contains("(Unlocked)", StringComparison.OrdinalIgnoreCase) ? false
                    : null;
                volumes.Add(new ApfsVolumeState(currentName ?? "(unknown APFS volume)", yes, locked));
                currentName = null;
            }
        }
        return volumes;
    }

    public static IReadOnlyList<BitLockerVolumeState> ParseManageBdeStatus(string output)
    {
        var result = new List<BitLockerVolumeState>();
        var lines = output.Split('\n');

        string? volume = null, conversion = null, protection = null, method = null;

        void Flush()
        {
            if (volume is null)
                return;
            var active =
                (conversion?.Contains("Fully Encrypted", StringComparison.OrdinalIgnoreCase) ?? false) ||
                (protection?.Contains("Protection On", StringComparison.OrdinalIgnoreCase) ?? false);
            result.Add(new BitLockerVolumeState(volume, conversion, protection, method, active));
            conversion = protection = method = null;
        }

        foreach (var raw in lines)
        {
            var line = raw.Trim();
            var volMatch = Regex.Match(line, @"^Volume\s+([A-Za-z]:)", RegexOptions.IgnoreCase);
            if (volMatch.Success)
            {
                Flush();
                volume = volMatch.Groups[1].Value.ToUpperInvariant();
                continue;
            }
            if (TryField(line, "Conversion Status", out var c)) conversion = c;
            else if (TryField(line, "Protection Status", out var p)) protection = p;
            else if (TryField(line, "Encryption Method", out var m)) method = m;
        }
        Flush();
        return result;
    }

    /// <summary>
    /// M4: parses <c>lsblk -rno NAME,FSTYPE</c> (raw, no-header, exactly the NAME + FSTYPE columns)
    /// and matches the FSTYPE FIELD exactly against "crypto_LUKS". The earlier <c>lsblk -f</c> +
    /// line-substring <c>Contains("crypto_LUKS")</c> approach let a hostile volume LABEL set to
    /// "crypto_LUKS" forge a Critical-FDE fact — with a raw NAME,FSTYPE pair and an exact field
    /// compare, no label/UUID/mountpoint text is in the output and no substring can spoof it.
    /// </summary>
    public static IReadOnlyList<LuksDeviceState> ParseLsblkF(string output)
    {
        var result = new List<LuksDeviceState>();
        foreach (var raw in output.Split('\n'))
        {
            var tokens = raw.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            // NAME may be empty-fstype (a whole disk / mapper child) — only a row whose SECOND
            // field is EXACTLY crypto_LUKS is a LUKS container.
            if (tokens.Length >= 2 && tokens[1] == "crypto_LUKS")
                result.Add(new LuksDeviceState(tokens[0], "crypto_LUKS"));
        }
        return result;
    }

    // Recovery password: eight groups of six digits separated by '-' (the 48-digit BitLocker form).
    private static readonly Regex RecoveryPassword = new(@"\b\d{6}(?:-\d{6}){7}\b", RegexOptions.Compiled);

    /// <summary>
    /// M1: the recovery password belongs to the Numerical-Password protector block it appears in,
    /// NOT to whatever "ID:" happened to come first in the output (typically the TPM protector's
    /// GUID). Track the MOST-RECENT "ID:" seen and bind it to the password the moment the password
    /// line is reached, so key_id is the ID from the same protector block.
    /// </summary>
    public static (string? KeyId, string? RecoveryPassword) ParseManageBdeProtectors(string output)
    {
        string? lastId = null;
        string? keyId = null;
        string? password = null;

        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            var idMatch = Regex.Match(line, @"^ID:\s*(\{[0-9A-Fa-f-]+\})");
            if (idMatch.Success)
                lastId = idMatch.Groups[1].Value;

            var pwMatch = RecoveryPassword.Match(line);
            if (pwMatch.Success && password is null)
            {
                password = pwMatch.Value;
                keyId = lastId; // the ID from THIS protector block, not the first ID in the output
            }
        }
        return (keyId, password);
    }

    private static bool TryField(string line, string label, out string value)
    {
        value = "";
        if (!line.StartsWith(label, StringComparison.OrdinalIgnoreCase))
            return false;
        var idx = line.IndexOf(':');
        if (idx < 0)
            return false;
        value = line[(idx + 1)..].Trim();
        return true;
    }
}
