namespace ForenSight.Modules.Mobile;

/// <summary>
/// Files in a folder a phone tool (idevicecrashreport, adb) wrote into. Such a tool can recreate the phone's symlinks on this computer, and their
/// targets are phone-controlled, so a link is never followed, hashed or parsed: it is skipped and counted. Only regular files come back.
/// </summary>
internal static class PhoneFiles
{
    private static readonly EnumerationOptions All = new() { AttributesToSkip = 0, IgnoreInaccessible = true, RecurseSubdirectories = false };

    /// <summary>Regular files under <paramref name="folder"/> whose name passes <paramref name="nameFilter"/>; a symbolic link or reparse point (file or folder) is skipped and counted, never entered.</summary>
    public static List<string> Regular(string folder, Func<string, bool> nameFilter, bool recurse, out int skippedLinks)
    {
        var files = new List<string>();
        skippedLinks = 0;
        if (!Directory.Exists(folder))
            return files;
        var pending = new Stack<string>();
        pending.Push(folder);
        while (pending.Count > 0)
        {
            var dir = pending.Pop();
            IEnumerable<FileSystemInfo> entries;
            try { entries = new DirectoryInfo(dir).EnumerateFileSystemInfos("*", All).ToList(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            foreach (var e in entries.OrderBy(x => x.FullName, StringComparer.Ordinal))
            {
                if (e.LinkTarget is not null || e.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    skippedLinks++;
                else if (e is DirectoryInfo)
                {
                    if (recurse) pending.Push(e.FullName);
                }
                else if (nameFilter(e.Name))
                    files.Add(e.FullName);
            }
        }
        return files;
    }

    public static string LinkNote(int skippedLinks) =>
        $"{skippedLinks:N0} symbolic link{(skippedLinks == 1 ? "" : "s")} or reparse point(s) in the folder the phone tool wrote were not followed, hashed or parsed (a link's target is chosen by the phone and could point at another file on this computer).";
}
