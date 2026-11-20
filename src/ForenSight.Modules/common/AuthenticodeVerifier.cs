using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace ForenSight.Modules.Common;

/// <summary>
/// Authenticode signature verification for a binary a persistence entry points at
/// (docs/PLAN-SYSTEM-NOISE-FILTERING.md §4, "the highest-value new signal"). Confirmed as standard
/// practice in X-Ways and EnCase, and the question every tier-one tool asks of a persistence target:
/// IS THE THING THIS AUTOSTART RUNS SIGNED?
///
/// WHY <c>WinVerifyTrust</c> AND NOT AN EMBEDDED-CERTIFICATE PARSER. Measured on the real Windows 11
/// host, 2026-09-06: of 60 <c>\Windows\System32</c> executables sampled, 60 reported
/// <c>SignatureType = Catalog</c> and ZERO were embedded-signed. A parser that reads the PE security
/// directory would therefore report every stock Windows binary as UNSIGNED — inverting the signal it
/// exists to provide, and turning the entire operating system into false positives.
///
/// A first cut called WinVerifyTrust with WTD_CHOICE_FILE alone and hit exactly that failure on the
/// real host: SecurityHealthSystray.exe and XblGameSaveTask.exe came back UNSIGNED while the OS
/// itself reported Type=Catalog, Status=Valid. WTD_CHOICE_FILE checks the EMBEDDED signature only.
/// Reaching a catalog signature takes the full sequence — hash the file with CryptCATAdminCalcHash,
/// find the catalog that vouches for that hash with CryptCATAdminEnumCatalogFromHash, then verify
/// through WTD_CHOICE_CATALOG — and only the embedded check is a fallback for when no catalog
/// vouches for the file. That is what this does, and it is the only arrangement that gives a
/// trustworthy answer on Windows.
///
/// WHY IT IS NOT APPLIED TO THE DELETED-RECORD WALK, though §4 lists it under this pass: the same
/// measurement showed those records do not contain the binaries at all. A deleted <c>vssadmin.exe</c>
/// record reported 11,223 bytes against a live 158,208, and <c>schtasks.exe</c> 485 against 302,592 —
/// two orders of magnitude out, because they are Windows Update DIFFERENTIAL payload carrying the name
/// of the binary they patch. There is no complete PE in them for any content signal to verify.
///
/// FORENSIC POSTURE. This opens the target file for READ. On Windows that is a normal file-API read;
/// modern Windows ships with NtfsDisableLastAccessUpdate enabled so no atime is written, but where it
/// is not, reading may update the file's atime. That is DISCLOSED by the caller rather than hidden.
/// Nothing is written, no child process is spawned (so a Gateway #15 module could use this), and on a
/// non-Windows host every call returns <see cref="SignatureStatus.NotApplicable"/> without throwing.
/// </summary>
public static class AuthenticodeVerifier
{
    /// <summary>The trust verdict, as a decoded FACT about the file — never a score. Severity stays
    /// with the analyzers (CLAUDE.md §4B).</summary>
    public enum SignatureStatus
    {
        /// <summary>Not a Windows host, or no path to check — the question was never asked.</summary>
        NotApplicable,

        /// <summary>The file does not exist, or could not be opened to check.</summary>
        Unreadable,

        /// <summary>Signed and trusted: the OS validated it, by embedded signature or by catalog.</summary>
        Trusted,

        /// <summary>No signature of any kind. On a persistence path this is the finding.</summary>
        Unsigned,

        /// <summary>Signed, but the signature did not validate — tampered, expired, revoked, or
        /// chaining to a root this machine does not trust.</summary>
        Untrusted,
    }

    public sealed record Result(SignatureStatus Status, string? Signer, string Detail);

    // WinVerifyTrust's generic verification action.
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdChoiceCatalog = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x00001000;
    private const uint WtdRevocationCheckNone = 0x00000010;

    private const uint TrustENoSignature = 0x800B0100;
    private const uint TrustEBadDigest = 0x80096010;
    private const uint TrustEExplicitDistrust = 0x800B0111;
    private const uint CertEExpired = 0x800B0101;
    private const uint CertEUntrustedRoot = 0x800B0109;
    private const uint CryptENoMatch = 0x80092004;
    private const uint TrustEProviderUnknown = 0x800B0001;
    private const uint TrustESubjectFormUnknown = 0x800B0003;
    private const uint TrustESubjectNotTrusted = 0x800B0004;

    /// <summary>Names Windows ships in its system directory that malware most often borrows, because a
    /// human reading a task list skims past them. Kept deliberately short and exact — this is used to
    /// state a FACT about a mismatch, never to accuse a name.</summary>
    private static readonly HashSet<string> SystemBinaryNames =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "winlogon.exe", "smss.exe",
            "explorer.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "spoolsv.exe", "wininit.exe",
        };

    /// <summary>A decoded RISK INDICATOR for the binary behind an autostart — a statement of fact about
    /// the artifact, never a score (CLAUDE.md §4B; severity stays with the analyzers).
    ///
    /// This exists because a signature verdict ALONE is not the finding. Measured on the real host
    /// 2026-09-06: the planted persistence entries pointed at genuine, catalog-valid, Microsoft-signed
    /// binaries — copied into <c>C:\Users\Public\svchost-update.exe</c> and
    /// <c>…\Temp\svchost-helper.exe</c>. Windows itself reports those as Valid, and so do we, correctly.
    /// A tool that reported only "signed: yes" would have called that scene clean. What makes it a
    /// finding is WHERE a trusted binary sits and WHAT it is called.</summary>
    public static string? RiskIndicator(string? executablePath, SignatureStatus status)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
            return null;

        // NOT Path.GetFileName: on a non-Windows host that does not treat '\' as a separator, so a
        // Windows path collected from an image would yield the whole string as the "name". These paths
        // are always Windows-shaped whatever machine is doing the analysis.
        var name = executablePath[(executablePath.LastIndexOfAny(new[] { '\\', '/' }) + 1)..];
        var inUserWritable = LooksUserWritable(executablePath);
        var borrowsSystemName = SystemBinaryNames.Contains(name)
            || SystemBinaryNames.Any(sysName =>
                name.StartsWith(Path.GetFileNameWithoutExtension(sysName), StringComparison.OrdinalIgnoreCase)
                && !name.Equals(sysName, StringComparison.OrdinalIgnoreCase));

        var notes = new List<string>();
        if (status == SignatureStatus.Unsigned && inUserWritable)
            notes.Add("unsigned binary in a user-writable location");
        else if (status == SignatureStatus.Unsigned)
            notes.Add("unsigned binary");
        else if (status == SignatureStatus.Untrusted)
            notes.Add("signature present but not valid");

        if (inUserWritable && borrowsSystemName)
            notes.Add("carries the name of a Windows system binary but runs from a user-writable " +
                      "location — the shape of masquerading, and true even when the FILE is validly " +
                      "signed, since copying a real signed system binary somewhere it does not " +
                      "belong keeps its signature intact");
        else if (inUserWritable)
            notes.Add("runs from a user-writable location rather than a program directory");

        return notes.Count == 0 ? null : string.Join("; ", notes);
    }

    /// <summary>Whether the path sits somewhere an unprivileged user can write. Matched against the
    /// host's own resolved folders rather than hardcoded strings, so it holds on a machine whose
    /// Windows or profile root is not in the usual place. Internal (not private): step 13 of
    /// docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7 reuses this exact test for
    /// <c>NoiseClassifier.PersistenceServiceNoiseReason</c> rather than inventing a second
    /// user-writable-location check.</summary>
    internal static bool LooksUserWritable(string path)
    {
        foreach (var folder in new[]
                 {
                     Environment.SpecialFolder.UserProfile, Environment.SpecialFolder.LocalApplicationData,
                     Environment.SpecialFolder.ApplicationData, Environment.SpecialFolder.CommonApplicationData,
                 })
        {
            var root = Environment.GetFolderPath(folder);
            if (!string.IsNullOrEmpty(root)
                && path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        // The profile root of ANOTHER account, and the shared Public profile, are user-writable too but
        // are not reachable through this process's own special folders.
        //
        // \Windows\Tasks (the legacy Task Scheduler folder) is here for the same reason \Temp\ is:
        // NtfsCollectionScope.WindowsSubtrees keeps BOTH in the collection scope explicitly because a
        // suspect can write there despite the path sitting under \Windows — a binary nested under
        // either subtree must never read as "inside a trusted system directory" just because the
        // parent \Windows itself is a stock location.
        return path.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase)
               || path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)
               || path.Contains(@"\Windows\Tasks\", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Extensions that mark the end of the executable in an unquoted command line.</summary>
    private static readonly string[] ExecutableSuffixes =
        { ".exe", ".com", ".scr", ".bat", ".cmd", ".pif" };

    /// <summary>The binary an autostart command actually RUNS, pulled out of the stored command line.
    /// A Run key holds whatever string the author typed, and the shapes seen in the wild all differ:
    ///
    ///   "C:\Program Files\App\app.exe" --background     quoted, with arguments
    ///   C:\Windows\system32\cmd.exe /c script.bat       unquoted with arguments
    ///   %SystemRoot%\system32\rundll32.exe foo.dll,X    environment variable, and the BINARY is
    ///                                                   rundll32 -- the .dll is its argument
    ///   C:\Program Files\Some App\run.exe               unquoted WITH SPACES in the path
    ///
    /// The last shape is the reason this cannot simply split on the first space. Environment variables
    /// are expanded rather than pattern-matched against hardcoded paths, so this resolves correctly on
    /// a machine whose Windows or Program Files lives somewhere non-standard.
    ///
    /// Returns null when nothing executable can be identified, which is a legitimate answer.</summary>
    public static string? ExtractExecutablePath(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
            return null;

        var text = command.Trim();

        // Quoted form: the author already told us where the path ends.
        if (text[0] == '"')
        {
            var close = text.IndexOf('"', 1);
            return close > 1 ? Expand(text[1..close]) : null;
        }

        // Unquoted: take the longest prefix that ends at an executable extension, so a path with
        // spaces survives. Scanning left to right stops at the FIRST such boundary, which is right:
        // in 'a.exe b.exe' the thing that runs is a.exe.
        foreach (var suffix in ExecutableSuffixes)
        {
            var at = text.IndexOf(suffix, StringComparison.OrdinalIgnoreCase);
            if (at < 0)
                continue;
            var end = at + suffix.Length;
            // Must be a real boundary, not '...exec' or 'foo.exestuff'.
            if (end == text.Length || text[end] is ' ' or ',' or '"' or '\t')
                return Expand(text[..end]);
        }

        // No recognisable executable extension: fall back to the first whitespace-delimited token,
        // which is the best available guess and is still worth checking.
        var space = text.IndexOf(' ');
        var candidate = space < 0 ? text : text[..space];
        return string.IsNullOrWhiteSpace(candidate) ? null : Expand(candidate);
    }

    /// <summary>Expand %VAR% against this host. Never throws on a hostile string.</summary>
    private static string? Expand(string value)
    {
        try
        {
            var expanded = Environment.ExpandEnvironmentVariables(value).Trim();
            return string.IsNullOrWhiteSpace(expanded) ? null : expanded;
        }
        catch
        {
            return value;
        }
    }

    /// <summary>Per-path memo. A machine's scheduled tasks point at the same handful of binaries over
    /// and over — cmd.exe, powershell.exe, rundll32.exe, svchost.exe — and a catalog lookup is the
    /// expensive part of this check, so verifying each distinct path once is the difference between a
    /// bounded cost and hundreds of repeated catalog enumerations (CLAUDE.md §3, speed discipline).
    /// Concurrent because collectors may run in parallel. Lives for the scan, like everything else.</summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, Result> Cache =
        new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Verify one file. Never throws: a hostile or missing path degrades to a status.</summary>
    // Verifies distinct paths in parallel into the cache; WinVerifyTrust is thread-safe and each call
    // hashes the whole binary, so serial verification of a few thousand Amcache paths took ~45 s.
    public static void Prewarm(IEnumerable<string?> filePaths, int maxDegree, CancellationToken ct)
    {
        var distinct = filePaths.Where(p => !string.IsNullOrWhiteSpace(p) && !Cache.ContainsKey(p!))
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        Parallel.ForEach(distinct, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = maxDegree },
            p => Verify(p));
    }

    public static Result Verify(string? filePath)
    {
        if (!string.IsNullOrWhiteSpace(filePath) && Cache.TryGetValue(filePath, out var cached))
            return cached;
        var result = VerifyUncached(filePath);
        if (!string.IsNullOrWhiteSpace(filePath))
            Cache[filePath] = result;
        return result;
    }

    private static Result VerifyUncached(string? filePath)
    {
        if (!OperatingSystem.IsWindows())
            return new Result(SignatureStatus.NotApplicable,
                null, "signature checking is a Windows facility; this scan ran on another host");

        if (string.IsNullOrWhiteSpace(filePath))
            return new Result(SignatureStatus.NotApplicable, null, "no binary path to check");

        // A bare name like 'cmd.exe' is what a task stores when it relies on the search path. Resolving
        // it against System32 is what Windows itself would do; without this the entry was reported as
        // "references a binary that is not there", which is a different and much louder finding than
        // the truth. Anything with a directory separator is taken literally.
        if (!File.Exists(filePath) && !filePath.Contains('\\') && !filePath.Contains('/'))
        {
            var system32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            var candidate = Path.Combine(system32, filePath);
            if (File.Exists(candidate))
                filePath = candidate;
        }

        if (!File.Exists(filePath))
            return new Result(SignatureStatus.Unreadable, null,
                $"'{filePath}' does not exist on this host — the autostart entry references a binary " +
                "that is not there, which is itself worth reading: it may have been removed after use");

        uint verdict;
        bool viaCatalog;
        try
        {
            (verdict, viaCatalog) = VerifyWithWinTrust(filePath);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException
                                      or SEHException or IOException or UnauthorizedAccessException)
        {
            return new Result(SignatureStatus.Unreadable, null,
                $"the file could not be checked ({ex.GetType().Name}: {ex.Message})");
        }

        var signer = TryReadEmbeddedSigner(filePath);

        return verdict switch
        {
            0 => new Result(SignatureStatus.Trusted, signer,
                viaCatalog
                    ? "signed and validated by Windows through a catalogue — the normal state for a stock " +
                      "operating-system binary, which carries no embedded certificate of its own"
                    : $"signed and validated by Windows through an embedded certificate" +
                      (signer is null ? string.Empty : $", subject '{signer}'")),
            TrustENoSignature or CryptENoMatch or TrustESubjectFormUnknown or TrustEProviderUnknown =>
                new Result(SignatureStatus.Unsigned, null,
                    "no signature — neither an embedded certificate nor a catalogue entry"),
            TrustEBadDigest => new Result(SignatureStatus.Untrusted, signer,
                "the file's contents do not match its signature — the binary was modified after signing"),
            CertEExpired => new Result(SignatureStatus.Untrusted, signer, "the signing certificate has expired"),
            CertEUntrustedRoot => new Result(SignatureStatus.Untrusted, signer,
                "the signature chains to a root this machine does not trust"),
            TrustEExplicitDistrust => new Result(SignatureStatus.Untrusted, signer,
                "the signature is explicitly distrusted on this machine"),
            TrustESubjectNotTrusted => new Result(SignatureStatus.Untrusted, signer,
                "the signature is present but not trusted for this purpose"),
            _ => new Result(SignatureStatus.Untrusted, signer,
                $"the Windows trust provider rejected the signature (status 0x{verdict:X8})"),
        };
    }

    /// <summary>The embedded certificate's subject, when there IS one. Null for a catalog-signed file,
    /// which is the normal state for a stock Windows binary — so a null signer alongside a Trusted
    /// status means "catalogued", not "unknown".</summary>
    private static string? TryReadEmbeddedSigner(string filePath)
    {
        try
        {
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(filePath));
            var name = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            return string.IsNullOrWhiteSpace(name) ? null : name;
        }
        catch
        {
            return null; // no embedded certificate, or it did not parse — both mean "no signer name"
        }
    }

    /// <summary>Verify through a CATALOG first, falling back to the embedded signature. Returns the
    /// trust status, and whether a catalog vouched for the file.</summary>
    private static (uint Status, bool ViaCatalog) VerifyWithWinTrust(string filePath)
    {
        using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        var hFile = stream.SafeFileHandle.DangerousGetHandle();

        IntPtr hCatAdmin = IntPtr.Zero;
        IntPtr hCatInfo = IntPtr.Zero;
        IntPtr pbHash = IntPtr.Zero;
        try
        {
            // SHA-256 first: catalogs on a modern Windows are SHA-256. A null algorithm falls back to
            // SHA-1, which no longer matches the catalogs that matter.
            if (CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
            {
                uint cbHash = 0;
                CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref cbHash, IntPtr.Zero, 0);
                if (cbHash > 0)
                {
                    pbHash = Marshal.AllocCoTaskMem((int)cbHash);
                    if (CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref cbHash, pbHash, 0))
                    {
                        hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, pbHash, cbHash, 0, IntPtr.Zero);
                        if (hCatInfo != IntPtr.Zero)
                        {
                            var info = new CatalogInfo { cbStruct = (uint)Marshal.SizeOf<CatalogInfo>() };
                            if (CryptCATCatalogInfoFromContext(hCatInfo, ref info, 0))
                                return (VerifyCatalogMember(filePath, hFile, info.wszCatalogFile,
                                    pbHash, cbHash, hCatAdmin), true);
                        }
                    }
                }
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // An older Windows without CryptCATAdminAcquireContext2 — fall through to embedded.
        }
        finally
        {
            if (hCatInfo != IntPtr.Zero && hCatAdmin != IntPtr.Zero)
                CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
            if (pbHash != IntPtr.Zero) Marshal.FreeCoTaskMem(pbHash);
            if (hCatAdmin != IntPtr.Zero) CryptCATAdminReleaseContext(hCatAdmin, 0);
        }

        return (VerifyEmbedded(filePath), false);
    }

    /// <summary>The file's hash is vouched for by a catalog — verify that catalog's own signature.</summary>
    private static uint VerifyCatalogMember(string filePath, IntPtr hFile, string catalogFile,
        IntPtr pbHash, uint cbHash, IntPtr hCatAdmin)
    {
        // The member tag is the file hash as an uppercase hex string; that is the form the catalog
        // indexes its members by.
        var tag = new System.Text.StringBuilder((int)cbHash * 2);
        var hashBytes = new byte[cbHash];
        Marshal.Copy(pbHash, hashBytes, 0, (int)cbHash);
        foreach (var b in hashBytes) tag.Append(b.ToString("X2"));

        var catInfo = new WinTrustCatalogInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustCatalogInfo>(),
            dwCatalogVersion = 0,
            pcwszCatalogFilePath = Marshal.StringToCoTaskMemUni(catalogFile),
            pcwszMemberTag = Marshal.StringToCoTaskMemUni(tag.ToString()),
            pcwszMemberFilePath = Marshal.StringToCoTaskMemUni(filePath),
            hMemberFile = hFile,
            pbCalculatedFileHash = pbHash,
            cbCalculatedFileHash = cbHash,
            pcCatalogContext = IntPtr.Zero,
            hCatAdmin = hCatAdmin,
        };
        var pCat = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustCatalogInfo>());
        var pData = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustData>());
        try
        {
            Marshal.StructureToPtr(catInfo, pCat, fDeleteOld: false);
            Marshal.StructureToPtr(NewTrustData(WtdChoiceCatalog, pCat), pData, fDeleteOld: false);
            var guid = GenericVerifyV2;
            return unchecked((uint)WinVerifyTrust(IntPtr.Zero, ref guid, pData));
        }
        finally
        {
            if (catInfo.pcwszCatalogFilePath != IntPtr.Zero) Marshal.FreeCoTaskMem(catInfo.pcwszCatalogFilePath);
            if (catInfo.pcwszMemberTag != IntPtr.Zero) Marshal.FreeCoTaskMem(catInfo.pcwszMemberTag);
            if (catInfo.pcwszMemberFilePath != IntPtr.Zero) Marshal.FreeCoTaskMem(catInfo.pcwszMemberFilePath);
            Marshal.FreeCoTaskMem(pCat);
            Marshal.FreeCoTaskMem(pData);
        }
    }

    /// <summary>No catalog vouches for it — check for a signature embedded in the file itself.</summary>
    private static uint VerifyEmbedded(string filePath)
    {
        var fileInfo = new WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = Marshal.StringToCoTaskMemUni(filePath),
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero,
        };
        var pFile = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
        var pData = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustData>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, fDeleteOld: false);
            Marshal.StructureToPtr(NewTrustData(WtdChoiceFile, pFile), pData, fDeleteOld: false);
            var guid = GenericVerifyV2;
            return unchecked((uint)WinVerifyTrust(IntPtr.Zero, ref guid, pData));
        }
        finally
        {
            if (fileInfo.pcwszFilePath != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
            Marshal.FreeCoTaskMem(pFile);
            Marshal.FreeCoTaskMem(pData);
        }
    }

    private static WinTrustData NewTrustData(uint unionChoice, IntPtr pUnion) => new()
    {
        cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
        pPolicyCallbackData = IntPtr.Zero,
        pSIPClientData = IntPtr.Zero,
        dwUIChoice = WtdUiNone,
        fdwRevocationChecks = WtdRevokeNone,
        dwUnionChoice = unionChoice,
        pFile = pUnion,
        dwStateAction = 0,
        hWVTStateData = IntPtr.Zero,
        pwszURLReference = IntPtr.Zero,
        // Offline-first (CLAUDE.md): revocation must never reach the network on an air-gapped scene.
        // Verified on the real host — a full persistence sweep opened ZERO network connections.
        dwProvFlags = WtdRevocationCheckNone | WtdCacheOnlyUrlRetrieval,
        dwUIContext = 0,
    };

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWVTData);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem,
        [MarshalAs(UnmanagedType.LPWStr)] string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile,
        ref uint pcbHash, IntPtr pbHash, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, IntPtr pbHash,
        uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CatalogInfo psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustCatalogInfo
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public IntPtr pcwszCatalogFilePath;
        public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
    }
}
