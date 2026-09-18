using System.Buffers.Binary;
using System.Text;

namespace ForenSight.Modules.Common;

/// <summary>
/// The "user-deleted only" posture for the $MFT deleted-record walk, plus the Recycle-Bin <c>$I</c>
/// metadata reader that makes a recycled record readable (operator decision 2026-09-05).
///
/// WHAT THIS CHANGES, AND THE TRADE IT MAKES. docs/PLAN-SYSTEM-NOISE-FILTERING.md §2 argued against
/// scoping this walk to user paths, because the walk exists to find what BYPASSED the recycle bin and
/// an attacker stages payload in \Windows\Temp. That reasoning optimises for ATTACKER activity. The
/// operator's goal here is USER activity — "only human intended files, not automated clutter" — which
/// is a different and equally legitimate question to ask of the same artifact. The trade is explicit:
/// in this mode a payload deleted from a system tree is NOT reported. <c>--include-system-deletions</c>
/// turns the mode off and restores the §2 behaviour, and the footprint states the exact dropped count
/// either way, so a run is never silently narrower than it appears.
///
/// WHY IT DROPS BY TREE RATHER THAN KEEPING BY TREE. The operator's brief named a keep-list (Users,
/// $Recycle.Bin, volume root) and a drop-list (Windows, Program Files, ProgramData, System Volume
/// Information) which together do not cover the volume. Implemented as the DROP list, deliberately:
/// NtfsCollectionScope's own reasoning is that "a case's evidence sits in C:\Work as readily as in
/// C:\Users, and a name-based allowlist would drop it." A keep-list would discard <c>C:\Work</c>,
/// <c>C:\cases</c> and every other folder a person made at the volume root — the exact failure the
/// scope was written to avoid. Dropping the four named vendor trees satisfies the brief's intent
/// without that regression.
/// </summary>
public static class UserDeletionScope
{
    /// <summary>Volume-relative trees whose deletions are the operating system maintaining itself.
    /// Everything NOT under one of these is kept: user profiles, the recycle bin, and any folder a
    /// person created at the volume root.</summary>
    private static readonly string[] SystemTrees =
    {
        "Windows",
        "Program Files",
        "Program Files (x86)",
        "ProgramData",
        "System Volume Information",
    };

    /// <summary>Files the OS writes at the volume ROOT, which no person put there. <c>bootex.log</c> is
    /// chkdsk's boot-time transcript.</summary>
    private static readonly HashSet<string> SystemRootFiles =
        new(StringComparer.OrdinalIgnoreCase) { "bootex.log" };

    /// <summary>The UWP/AppX package state tree inside a profile. Everything under it is written and
    /// removed by the package engine and by app background services — WebView2 blobs, local storage,
    /// manifest stubs — not by the person using the machine.
    ///
    /// <c>LocalState</c> IS EXEMPT and stays collected: that is where a packaged app keeps the user's
    /// OWN data, and where a UWP messenger keeps its message store. Excluding the whole Packages tree
    /// would be the same mistake as the Linux "installed applications" folder in reverse — dropping the
    /// evidence along with the plumbing.
    ///
    /// EXCEPT <c>LocalState\EBWebView</c>, which is the embedded Edge WebView2 runtime's own profile —
    /// Cache, Code Cache, Service Worker and blob_storage. Measured on the 2026-09-05 seeded run, 25 of
    /// the 38 surviving records were exactly this: hex cache blobs, index/index-dir, and blob_storage
    /// entries under one widget host. It is the browser engine's scratch, not the app's user data, so
    /// the LocalState exemption does not reach it.</summary>
    private static bool IsPackageState(string[] segments)
    {
        if (segments.Length <= 4
            || !segments[0].Equals("Users", StringComparison.OrdinalIgnoreCase)
            || !segments[2].Equals("AppData", StringComparison.OrdinalIgnoreCase)
            || !segments[3].Equals("Local", StringComparison.OrdinalIgnoreCase)
            || !segments[4].Equals("Packages", StringComparison.OrdinalIgnoreCase))
            return false;

        if (segments.Any(x => x.Equals("EBWebView", StringComparison.OrdinalIgnoreCase)))
            return true;
        return !segments.Any(x => x.Equals("LocalState", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Stock OS and framework payload identified by NAME, for records whose path is gone.
    /// Every pattern here was taken from the 2026-09-06 real-host run, not guessed:
    ///
    ///  - <c>prn*.vbs</c>/<c>pubprn.vbs</c> — the printer administration scripts Windows ships in
    ///    <c>System32\Printing_Admin_Scripts</c> (prnmngr, prnqctl, prnport, prndrvr, prnjobs seen).
    ///  - <c>*.Tests.ps1</c> and the Pester harness files — the PowerShell unit-testing framework
    ///    shipped under <c>WindowsPowerShell\Modules\Pester</c>. This was 137 of the 774 visible rows,
    ///    and it is worth naming the mistake: these were assumed to be PowerShell's own start-up
    ///    policy probes until the names were actually read.
    ///  - <c>*CompDB*.xml</c> / <c>*.cix.xml</c> — Windows Update component-database manifests
    ///    (<c>express.psf.cix.xml</c> alone was 91 rows).
    ///  - <c>StoreLogo*</c>/<c>DefaultIcon*</c> — AppX package tile art.
    ///
    /// NOT INCLUDED, though proposed: <c>*Page.png</c> and <c>*Connector.png</c>. Those would match a
    /// screenshot a person saved as <c>FrontPage.png</c>, and this list is applied to records that have
    /// no path to disambiguate them with. A rule that cannot tell a user's picture from an app's icon
    /// does not belong in a filter whose whole purpose is finding user files.</summary>
    /// Split from <see cref="AuthorableName"/> deliberately. Nothing here collides with a name a
    /// person would choose, so it is stock payload WHEREVER it sits and needs no user-folder escape.
    private static readonly System.Text.RegularExpressions.Regex StockFrameworkName = new(
        @"^(prn[a-z]*\.vbs|pubprn\.vbs)$"
        + @"|CompDB[^\\/]*\.xml$|\.cix\.xml$"
        + @"|^(StoreLogo|DefaultIcon)[^\\/]*\.(png|jpg)$",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase
        | System.Text.RegularExpressions.RegexOptions.Compiled
        | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>Framework payload whose names a PERSON could plausibly have written — a developer
    /// writing PowerShell tests produces <c>*.Tests.ps1</c> exactly like Pester ships them. Dropped as
    /// shipped payload wherever an app put it, but kept when it sits in a folder the user keeps their
    /// own work in.</summary>
    private static readonly System.Text.RegularExpressions.Regex AuthorableFrameworkName = new(
        @"\.Tests\.ps1$|^(Pester[^\\/]*\.psm1|SetupTeardown\.ps1|Coverage\.ps1)$",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase
        | System.Text.RegularExpressions.RegexOptions.Compiled
        | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>Vendor compliance texts that ship inside a package. Dropped ONLY when the record is
    /// not in a folder the user keeps their own work in — a person can perfectly well save a file
    /// called <c>credits.txt</c> to their Desktop, and that one is evidence.</summary>
    private static readonly HashSet<string> VendorTextFiles =
        new(StringComparer.OrdinalIgnoreCase)
        { "NOTICE.txt", "REVISION.txt", "ThirdPartyNotice.txt", "ThirdPartyNotices.txt" };
    // LICENSE.txt and credits.txt were on this list and were REMOVED on operator judgement 2026-09-06:
    // both are names a person genuinely uses, and a licence a suspect saved is evidence. They now
    // survive wherever they sit. The cost of keeping them is a handful of rows; the cost of the other
    // mistake is a deleted user file that never appears. Same call as rejecting 'Dog.png'.

    /// <summary>The folders a person keeps their own work in — where a vendor-shaped name is still
    /// treated as theirs.</summary>
    private static readonly HashSet<string> UserWorkFolders =
        new(StringComparer.OrdinalIgnoreCase)
        { "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music" };

    private static bool IsInUserWorkFolder(string[] segments) =>
        segments.Length > 2
        && segments[0].Equals("Users", StringComparison.OrdinalIgnoreCase)
        && UserWorkFolders.Contains(segments[2]);

    /// <summary>Scratch files a runtime creates and removes as part of simply starting up.
    /// <c>__PSScriptPolicyTest_*.ps1</c> is the probe PowerShell writes to test its own execution
    /// policy on every launch — it carries a script extension, so nothing else here would stop it.
    /// <c>todelete_&lt;hex&gt;</c> is Chromium's deferred-delete marker.</summary>
    private static readonly System.Text.RegularExpressions.Regex RuntimeScratchName = new(
        @"^(__PSScriptPolicyTest_|todelete_)",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase
        | System.Text.RegularExpressions.RegexOptions.Compiled
        | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>A browser/WebView cache blob: a hex digest with a numeric generation suffix, such as
    /// <c>c2fz2f2b76cfb58c_0</c>. Chromium's cache and WebView2 emit thousands; a person names nothing
    /// this way. Distinct from the bare-hex rule in MetadataNoiseRules, which the <c>_0</c> tail
    /// defeats.</summary>
    private static readonly System.Text.RegularExpressions.Regex CacheBlobName = new(
        @"^[0-9a-f]{12,}_[0-9]+$",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase
        | System.Text.RegularExpressions.RegexOptions.Compiled
        | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    /// <summary>Extensions worth keeping when a record's path could NOT be resolved. An unlocated
    /// record has no context at all, so the name is the only evidence it carries — and these are the
    /// names that still mean something to an investigator. The operator's list, plus the legacy Office
    /// and archive siblings whose absence would be a hole (.doc next to .docx, .jpeg next to .jpg).
    /// <c>.js</c> is deliberately ABSENT: measured on the real host its unlocated records were
    /// overwhelmingly bundler chunks of installed applications, not anything a person wrote.</summary>
    private static readonly HashSet<string> UserDocumentExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".pdf", ".rtf", ".txt", ".csv",
            ".zip", ".rar", ".7z",
            // Images are NOT here: they moved to the hide-when-unlocated set below, because on a stock
            // machine an unlocated image is overwhelmingly shipped app art. A picture deleted from a
            // resolvable path is still reported in full.
            ".py", ".vbs", ".bat", ".cmd",
        };

    /// <summary>Loadable code. An unlocated one of these is the hardest case in this whole module: it
    /// is either a stock OS binary a Windows update replaced (916 of them on the 2026-09-05 host) or
    /// an intruder's payload, and with no resolved path there is nothing in the NAME that separates
    /// the two. So it is neither kept in the human view nor destroyed outright — it is STAMPED
    /// (<see cref="Verdict.Hide"/>), which keeps it reachable to the malware pipeline (a Medium+
    /// scored hit still survives) but REMOVES it from both facts.json and report.html per CLAUDE.md
    /// §2a — there is no toggle. A content signal (Authenticode) or an execution signal (Prefetch/
    /// Amcache correlation) is what promotes one to a score that survives the drop.</summary>
    private static readonly HashSet<string> ExecutableExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".sys", ".ocx", ".scr", ".drv", ".efi", ".cpl", ".tlb", ".msi",
            // Images and PowerShell code join them for the SAME reason, measured 2026-09-06: of 133
            // unlocated images on a machine nobody had deleted a picture on, every one was shipped app
            // art, and all 99 unlocated .ps1/.psm1 were Pester's assertion functions and stock Windows
            // modules. On a stock machine this type is dominated by package payload, and with no path
            // there is nothing to tell an app icon from a holiday photo.
            //
            // WHY NOT AN EXACT-NAME LIST, which was proposed as "zero false positive": those 133 rows
            // carry 105 DISTINCT names, specific to this machine's installed apps, so the list rots on
            // the next disk. And it would have to contain 'Dog.png', 'Cat.png', 'Bike.png' and
            // 'Backpack.png' (Paint's sample assets) plus 'Mock.ps1', 'Match.ps1' and 'Utility.psm1' —
            // names a real person's photos and scripts genuinely have. A list like that silently eats
            // a suspect's pet photos on the next machine. Hiding by TYPE-WHEN-UNLOCATED costs a row
            // that a Medium+ score can still promote back into view, needs no list, and cannot rot.
            ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp",
            ".ps1", ".psm1", ".ps1xml",
        };

    /// <summary>What the user-deleted-only posture does with a record.</summary>
    public enum Verdict
    {
        /// <summary>Report it: this is what a person did.</summary>
        Keep,

        /// <summary>Stamp the fact as noise so the malware pipeline still reaches it, then let
        /// CLAUDE.md §2a decide: a stamped row is REMOVED from both facts.json and report.html unless
        /// an analyzer scores it Medium or above — there is no toggle, and this verdict is exactly for
        /// anything a SUSPECT COULD HAVE PLANTED, an unallocated executable being its clearest case.</summary>
        Hide,

        /// <summary>Do not emit. Reserved for records that are provably the OS talking to itself and
        /// carry no recoverable bytes — the caller checks the bytes, because a record whose content is
        /// still addressable must never be destroyed by a NOISE decision.</summary>
        Drop,
    }

    /// <summary>Whether a record survives the user-deleted-only posture. <paramref name="path"/> null
    /// means the parent chain did not resolve — those are judged on the name alone.</summary>
    public static bool IsUserDeletion(string? fileName, string? path) =>
        Classify(fileName, path) == Verdict.Keep;

    /// <summary>The three-way judgement. See <see cref="Verdict"/>.</summary>
    public static Verdict Classify(string? fileName, string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            var dot = fileName is null ? -1 : fileName.LastIndexOf('.');
            if (dot < 0)
                return Verdict.Drop;
            var ext = fileName![dot..];
            if (StockFrameworkName.IsMatch(fileName) || AuthorableFrameworkName.IsMatch(fileName)
                || VendorTextFiles.Contains(fileName))
                return Verdict.Drop;
            if (UserDocumentExtensions.Contains(ext))
                return Verdict.Keep;
            return ExecutableExtensions.Contains(ext) ? Verdict.Hide : Verdict.Drop;
        }

        foreach (var tree in SystemTrees)
        {
            if (path.StartsWith(tree, StringComparison.OrdinalIgnoreCase)
                && (path.Length == tree.Length || path[tree.Length] == '\\'))
                return Verdict.Drop;
        }

        var segments = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        // A file sitting at the volume root that the OS itself wrote there.
        if (segments.Length == 1 && SystemRootFiles.Contains(segments[0]))
            return Verdict.Drop;
        if (IsPackageState(segments))
            return Verdict.Drop;
        if (fileName is not null && (CacheBlobName.IsMatch(fileName) || RuntimeScratchName.IsMatch(fileName)))
            return Verdict.Drop;
        if (fileName is not null && StockFrameworkName.IsMatch(fileName))
            return Verdict.Drop;
        if (fileName is not null && !IsInUserWorkFolder(segments)
            && (AuthorableFrameworkName.IsMatch(fileName) || VendorTextFiles.Contains(fileName)))
            return Verdict.Drop;

        return Verdict.Keep;
    }

    /// <summary>The account a deleted record belonged to, read from the path Windows itself lays out:
    /// <c>Users\alice\...</c> names the account, <c>$Recycle.Bin\S-1-5-21-…\...</c> names its SID.
    /// Null when the path says nothing. Deliberately NOT read from the security descriptor: that lives
    /// in $Secure:$SDS behind a 32-bit index in $STANDARD_INFORMATION, needs a whole new parser, and
    /// would still report 'Administrators' for many files a person put on their own Desktop.</summary>
    public static string? AccountFromPath(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return null;
        var parts = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
            return null;
        if (parts[0].Equals("Users", StringComparison.OrdinalIgnoreCase)
            || parts[0].Equals("$Recycle.Bin", StringComparison.OrdinalIgnoreCase))
            return parts[1];
        return null;
    }

    // ---- Recycle-Bin $I metadata -----------------------------------------------------------------

    /// <summary>What a <c>$I</c> file records about the file that was recycled.</summary>
    public sealed record RecycleMetadata(string OriginalPath, long OriginalSize, DateTime? DeletedUtc);

    /// <summary>Parse a Recycle-Bin <c>$I</c> file body. Two on-disk formats exist and both are read:
    /// version 1 (Vista–8.1) carries a fixed 260-character path; version 2 (Windows 10/11) carries an
    /// explicit character count then the path. Layout: 8-byte version, 8-byte original size, 8-byte
    /// deletion FILETIME, then the path as UTF-16LE.
    ///
    /// This is why the file matters: an emptied recycle bin leaves <c>$R7X2K9A.txt</c> in the $MFT,
    /// which names nothing. Its paired <c>$I7X2K9A.txt</c> is 544 bytes, therefore RESIDENT, therefore
    /// already inside the MFT record this walk reads — the original full path, the original size and
    /// the moment of deletion are recoverable with no extra I/O at all.
    ///
    /// Returns null on any malformed input: the bytes come off a seized volume and are attacker
    /// controllable, so a bad length or a truncated buffer degrades to "no metadata", never throws.</summary>
    public static RecycleMetadata? ParseRecycleMetadata(ReadOnlySpan<byte> data)
    {
        if (data.Length < 24)
            return null;

        var version = BinaryPrimitives.ReadInt64LittleEndian(data);
        var size = BinaryPrimitives.ReadInt64LittleEndian(data[8..]);
        var fileTime = BinaryPrimitives.ReadInt64LittleEndian(data[16..]);

        ReadOnlySpan<byte> pathBytes;
        if (version == 2)
        {
            if (data.Length < 28)
                return null;
            var chars = BinaryPrimitives.ReadInt32LittleEndian(data[24..]);
            // The count includes the terminating NUL, and is attacker-controlled: bound it against the
            // buffer we actually hold rather than trusting it.
            if (chars <= 1 || (long)chars * 2 > data.Length - 28)
                return null;
            pathBytes = data.Slice(28, (chars - 1) * 2);
        }
        else if (version == 1)
        {
            if (data.Length < 24 + 520)
                return null;
            pathBytes = data.Slice(24, 520);
        }
        else
        {
            return null; // an unknown version is not something to guess at
        }

        var path = Encoding.Unicode.GetString(pathBytes);
        var nul = path.IndexOf('\0');
        if (nul >= 0)
            path = path[..nul];
        if (path.Length == 0)
            return null;

        DateTime? deleted = null;
        // FILETIME range check: 0 means "not set", and a wild value must not throw out of a parser.
        if (fileTime > 0 && fileTime < 0x7FFF_FFFF_FFFF_FFFF)
        {
            try { deleted = DateTime.FromFileTimeUtc(fileTime); }
            catch (ArgumentOutOfRangeException) { deleted = null; }
        }

        return new RecycleMetadata(path, size < 0 ? 0 : size, deleted);
    }

    /// <summary>The shared tag of a Recycle-Bin pair: <c>$I7X2K9A.txt</c> and <c>$R7X2K9A.txt</c> both
    /// yield <c>7X2K9A.txt</c>, which is how the metadata stub is matched to the payload record.
    /// Null when the name is not one of the pair.</summary>
    public static string? RecycleTag(string? fileName) =>
        fileName is { Length: > 2 } && fileName[0] == '$' && (fileName[1] is 'I' or 'R' or 'i' or 'r')
            ? fileName[2..]
            : null;
}
