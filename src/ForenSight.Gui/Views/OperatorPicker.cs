using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using ForenSight.Gui.Models;

namespace ForenSight.Gui.Views;

/// <summary>
/// File and folder pickers that show the OPERATOR's files, not root's.
///
/// Elevated on macOS, NSOpenPanel runs as root: its Desktop/Documents/Downloads sidebar is root's
/// (/var/root) and it ignores SuggestedStartLocation, so a licence on the operator's Desktop is
/// invisible (measured on 0.9.5 — the panel never even asked TCC for the operator's Desktop). There the
/// picker is shown by osascript running as the invoking user, so it is their own panel and sidebar.
/// Everywhere else it is Avalonia's platform picker, unchanged.
/// </summary>
internal static class OperatorPicker
{
    public static Task<string?> PickLicenceAsync(Visual owner) =>
        PickFileAsync(owner, "Choose a licence file — on this computer or a USB drive",
            new FilePickerFileType("ForenSight licence (*.forensight)") { Patterns = new[] { "*.forensight" } });

    public static async Task<string?> PickFileAsync(Visual owner, string title, params FilePickerFileType[] filters)
    {
        if (AsOperatorUser() is { } user)
            return await ChooseAsOperatorAsync(user, "file", title);

        var topLevel = TopLevel.GetTopLevel(owner);
        if (topLevel is null)
            return null;
        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            SuggestedStartLocation = await topLevel.StorageProvider.TryGetFolderFromPathAsync(OperatorPaths.Desktop),
            FileTypeFilter = filters.Length == 0 ? null : filters.Append(FilePickerFileTypes.All).ToArray(),
        });
        return files.Count > 0 ? files[0].TryGetLocalPath() : null;
    }

    public static async Task<string?> PickFolderAsync(Visual owner, string title)
    {
        if (AsOperatorUser() is { } user)
            return await ChooseAsOperatorAsync(user, "folder", title);

        var topLevel = TopLevel.GetTopLevel(owner);
        if (topLevel is null)
            return null;
        var folders = await topLevel.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            SuggestedStartLocation = await topLevel.StorageProvider.TryGetFolderFromPathAsync(OperatorPaths.Desktop),
        });
        return folders.Count > 0 ? folders[0].TryGetLocalPath() : null;
    }

    // The invoking user when this is an elevated macOS run started by SelfElevation (or sudo); else null.
    private static string? AsOperatorUser()
    {
        var user = Environment.GetEnvironmentVariable("SUDO_USER");
        return OperatingSystem.IsMacOS() && Environment.IsPrivilegedProcess
               && !string.IsNullOrWhiteSpace(user) && user != "root" && File.Exists("/usr/bin/osascript")
            ? user
            : null;
    }

    // `sudo -u <user> osascript` with an argument array; prompt and start folder travel as argv, never
    // spliced into the script. Cancel (exit 1, error -128) and any failure return null.
    private static async Task<string?> ChooseAsOperatorAsync(string user, string kind, string title)
    {
        var info = new ProcessStartInfo("/usr/bin/sudo")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in new[]
                 {
                     "-u", user, "/usr/bin/osascript",
                     "-e", "on run argv",
                     "-e", $"POSIX path of (choose {kind} with prompt (item 1 of argv) default location (POSIX file (item 2 of argv)))",
                     "-e", "end run",
                     title, OperatorPaths.Desktop,
                 })
            info.ArgumentList.Add(a);

        try
        {
            using var process = Process.Start(info);
            if (process is null)
                return null;
            var output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync();
            var path = output.Trim();
            return process.ExitCode == 0 && path.Length > 0 ? Path.TrimEndingDirectorySeparator(path) : null;
        }
        catch (Exception)
        {
            return null;
        }
    }
}
