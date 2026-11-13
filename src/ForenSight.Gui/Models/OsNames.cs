using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Gui.Models;

/// <summary>User-facing OS names: one place maps the HostOs enum to Windows, macOS, Linux.</summary>
public static class OsNames
{
    public static string Display(HostOs os) => os switch { HostOs.MacOS => "macOS", _ => os.ToString() };

    /// <summary>"macOS 15.1" from the read-only SystemVersion.plist; null off a Mac or when unreadable.</summary>
    public static string? MacProductVersion()
    {
        try
        {
            const string plist = "/System/Library/CoreServices/SystemVersion.plist";
            if (!File.Exists(plist)) return null;
            var xml = File.ReadAllText(plist);
            string? Key(string k) => Regex.Match(xml, $@"<key>{k}</key>\s*<string>(.*?)</string>") is { Success: true } m ? m.Groups[1].Value : null;
            var name = Key("ProductName"); var ver = Key("ProductVersion");
            if (ver is null) return null;
            return $"{(name is null or "Mac OS X" ? "macOS" : name)} {ver}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }
}
