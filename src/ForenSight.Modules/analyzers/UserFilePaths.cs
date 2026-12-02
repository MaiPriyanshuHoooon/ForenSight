using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>The one "is this a person's own file" test, shared by the correlation verdict and the PII severity ladder.</summary>
internal static class UserFilePaths
{
    private static readonly string[] SystemRoots = { "tmp", "private", "etc", "var", "usr", "bin", "sbin", "opt", "lib", "lib64", "proc", "sys", "dev", "boot", "srv", "run", "snap", "cores", "System", "Library", "Applications" };
    private static readonly string[] WinSystemDirs = { "Windows", "Program Files", "Program Files (x86)", "ProgramData", "$WINDOWS.~BT", "System Volume Information", "Recovery" };
    private static readonly string[] ToolDirs = { ".cache", ".config", ".mozilla", ".thunderbird", ".npm", ".cargo", ".rustup", ".gradle", ".m2", ".nuget", ".dotnet", ".pyenv", ".rbenv", ".nvm", ".conda", ".claude", ".vscode", ".antigravity", ".gemini", ".cursor", ".windsurf", ".codeium", ".gem", ".bundle", ".node-gyp", ".cocoapods", ".oh-my-zsh", ".zsh_sessions" };
    private static readonly string[] ProjectToolDirs = { ".git", ".tox", ".venv" };   // tool bookkeeping wherever a project sits
    private static readonly string[] AppDataVendors = { "Temp", "Packages", "Microsoft", "Google", "Mozilla", "Programs", "Adobe", "npm", "Code", "pip", "JetBrains", "Apple", "Apple Computer", "Discord", "Slack", "Zoom", "Dropbox", "Spotify", "Nuitka", "NuGet", "Docker", "Postman", "Opera Software", "BraveSoftware", "Comms", "ConnectedDevices", "CrashDumps", "D3DSCache", "VirtualStore" };

    // An array, not Split('/', '\\', opts): that binds '\\' to the int COUNT overload and never splits a Windows path.
    private static readonly char[] PathSeparators = { '/', '\\' };

    internal const string SystemFolder = "system folder", ToolCache = "tool cache", AppData = "app data", NoiseRule = "system-noise rule";

    /// <summary>Why a hit path is not a person's document (a system tree, a tool cache or app-data folder directly under a home, a noise rule), or null when it is one. Cloud-sync folders, trash and user-named hidden folders (~/.private, C:\stash, UNC shares, %APPDATA%\stash) DO count: they are where files get hidden.
    /// Ceiling: anything under ~/Library other than iCloud Drive and CloudStorage is treated as app data.</summary>
    internal static string? NotUserFileReason(string? path, Func<string, bool> noise)
    {
        if (string.IsNullOrEmpty(path)) return null;
        var parts = path.Split(PathSeparators, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length > 3 && parts[0] == "System" && parts[1] == "Volumes" && parts[2] == "Data") parts = parts[3..];   // macOS Data volume
        if (parts.Length > 0 && SystemRoots.Contains(parts[0], StringComparer.Ordinal)) return SystemFolder;
        if (parts.Length > 1 && parts[0].EndsWith(':') && WinSystemDirs.Contains(parts[1], StringComparer.OrdinalIgnoreCase)) return SystemFolder;
        var home = HomeChildIndex(parts);
        if (home >= 0 && home < parts.Length)
        {
            var seg = parts[home];
            if (ToolDirs.Contains(seg, StringComparer.OrdinalIgnoreCase)) return ToolCache;
            if (seg.Equals(".local", StringComparison.OrdinalIgnoreCase) && !(home + 2 < parts.Length && parts[home + 1] == "share" && parts[home + 2] == "Trash")) return ToolCache;   // Linux app state; the trash stays
            if (seg.Equals("Library", StringComparison.OrdinalIgnoreCase) && !(home + 1 < parts.Length && parts[home + 1] is "CloudStorage" or "Mobile Documents")) return AppData;   // app data, except cloud-sync roots
            if (seg.Equals("AppData", StringComparison.OrdinalIgnoreCase) && home + 2 < parts.Length && AppDataVendors.Contains(parts[home + 2], StringComparer.OrdinalIgnoreCase)) return AppData;
        }
        if (parts.Any(p => ProjectToolDirs.Contains(p, StringComparer.OrdinalIgnoreCase))) return ToolCache;
        return noise(path) ? NoiseRule : null;
    }

    /// <summary>True for a rooted path under no home folder (/Volumes/USB/x, /mnt/x, C:\stash\x, a UNC share): it may still be the user's file, but it is never labelled a user document.</summary>
    internal static bool IsOutsideHome(string? path)
    {
        if (string.IsNullOrEmpty(path) || !(path[0] is '/' or '\\' || path.Length > 1 && path[1] == ':')) return false;
        var parts = path.Split(PathSeparators, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length > 3 && parts[0] == "System" && parts[1] == "Volumes" && parts[2] == "Data") parts = parts[3..];   // macOS Data volume
        return HomeChildIndex(parts) < 0;
    }

    /// <summary>Index of the first segment inside a home folder (/Users/x, /home/x, /root, C:\Users\x), or -1 when the path is not under one.</summary>
    private static int HomeChildIndex(string[] parts) => parts switch
    {
        [var u, _, ..] when u.Equals("Users", StringComparison.OrdinalIgnoreCase) || u == "home" => 2,
        ["root", ..] => 1,
        [var d, var u, _, ..] when d.EndsWith(':') && u.Equals("Users", StringComparison.OrdinalIgnoreCase) => 3,
        _ => -1,
    };

    /// <summary>True when a fact's text came from a person's own file (or a phone's user content): a real path outside system, tool-cache and app-data trees, and not a browser store.</summary>
    internal static bool IsUserFile(Fact f, Func<string, bool> noise)
    {
        var module = f.ModuleId;
        if (module.StartsWith("mobile.", StringComparison.Ordinal)) return true;   // phone content is the user's own
        if (module.Contains("browser", StringComparison.OrdinalIgnoreCase)) return false;
        var path = SourcePathOf(f);
        return !string.IsNullOrEmpty(path) && NotUserFileReason(path, noise) is null;
    }

    private static readonly string[] PathFields = { "path", "file_path", "full_path", "source_file", "original_path", "image_path" };
    private static string? SourcePathOf(Fact f)
    {
        foreach (var k in PathFields) if (f.Fields.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v)) return v;
        return null;
    }
}
