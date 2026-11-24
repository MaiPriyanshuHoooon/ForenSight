using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows §8.3 selective-process minidump fallback (docs/decisions/ram-acquisition.md §4 Option C):
/// the labeled *degraded consolation* when FULL physical RAM capture fails — WinPmem's driver blocked
/// by HVCI/VBS/Secured-core, or a non-zero exit. This is NOT a full RAM image; it dumps a small
/// curated set of high-value processes (lsass + common browsers) via <c>dbghelp!MiniDumpWriteDump</c>,
/// each written off-target under --output and hashed. The CALLER labels the manifest unmistakably as
/// PARTIAL (see <see cref="MemoryAcquirerRunner.BuildMinidumpOutcome"/>) so a partial dump can never
/// read as a full capture.
///
/// Windows-only + runtime-gated (called under <c>OperatingSystem.IsWindows()</c>); UNVERIFIED on this
/// macOS dev host — the P/Invoke cannot run here. Its labeling/OS-gating is unit-tested; the dump
/// mechanics themselves are §17 provisioning-round hardware verification.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WindowsMinidumpFallback
{
    // MINIDUMP_TYPE.MiniDumpWithFullMemory — a process's full address space (what forensic value
    // needs), not just a stack minidump.
    private const int MiniDumpWithFullMemory = 0x00000002;

    // High-value targets (§8.3): credentials (lsass) + browser process memory. Curated + small — a
    // blind "dump everything" would be huge and mostly noise; this is the honest lazy default set.
    private static readonly string[] TargetProcessNames = { "lsass", "chrome", "msedge", "firefox", "brave" };

    [DllImport("dbghelp.dll", SetLastError = true)]
    private static extern bool MiniDumpWriteDump(
        IntPtr hProcess, uint processId, SafeFileHandle hFile, int dumpType,
        IntPtr exceptionParam, IntPtr userStreamParam, IntPtr callbackParam);

    /// <summary>Dumps each openable target process to an off-target `.dmp` under --output, hashes it,
    /// and returns one descriptor string per successful dump ("name(pid) → path sha256=…"). Never
    /// throws — a process that can't be opened/dumped is footprint-logged and skipped.</summary>
    public static async Task<IReadOnlyList<string>> CaptureAsync(
        string moduleId, CollectionContext context, CancellationToken ct)
    {
        var dumps = new List<string>();
        foreach (var name in TargetProcessNames)
        {
            Process[] procs;
            try { procs = Process.GetProcessesByName(name); }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                continue;
            }

            foreach (var proc in procs)
            {
                try
                {
                    var descriptor = await DumpOneAsync(moduleId, context, proc, ct);
                    if (descriptor is not null)
                        dumps.Add(descriptor);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"A memory dump of '{name}' was not saved. Process {SafePid(proc)}: {ex.GetType().Name}: {ex.Message}.");
                }
                finally { proc.Dispose(); }
            }
        }
        return dumps;
    }

    private static async Task<string?> DumpOneAsync(string moduleId, CollectionContext context, Process proc, CancellationToken ct)
    {
        int pid = proc.Id;
        var name = proc.ProcessName;
        var dumpPath = Path.Combine(context.OutputDirectory, $"minidump-{name}-{pid}.dmp");

        bool ok;
        using (var file = new FileStream(dumpPath, FileMode.Create, FileAccess.Write, FileShare.None))
            ok = MiniDumpWriteDump(proc.Handle, (uint)pid, file.SafeFileHandle, MiniDumpWithFullMemory, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);

        if (!ok)
        {
            TryDelete(dumpPath); // never leave a partial/failed .dmp behind
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"A memory dump of '{name}' could not be written. MiniDumpWriteDump failed (pid {pid}, Win32 error {Marshal.GetLastWin32Error()}).");
            return null;
        }

        // L1: if hashing/sidecar-writing throws, the .dmp + any partial sidecar must not be left
        // orphaned off-target and must not be listed as a produced dump — purge all three, skip it.
        ImageHashResult hash;
        try
        {
            hash = await ImageHasher.HashFileAsync(dumpPath, ct);
            await ImageHasher.WriteSidecarsAsync(dumpPath, hash, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            TryDelete(dumpPath);
            TryDelete(dumpPath + ".sha256");
            TryDelete(dumpPath + ".md5");
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The memory dump of '{name}' was deleted and not listed. Its hashing or sidecar step failed (pid {pid}, {ex.GetType().Name}).");
            return null;
        }

        context.Footprint.Record(FootprintKind.CliChild, moduleId,
            $"Saved a partial memory dump of '{name}' (one process only). Process {pid} → '{dumpPath}' ({hash.ByteCount} bytes, sha256={hash.Sha256Hex}). " +
            "This is process memory only, not a full physical RAM image (degraded consolation).");
        return $"{name}({pid}) → {Path.GetFileName(dumpPath)} sha256={hash.Sha256Hex}";
    }

    private static int SafePid(Process p)
    {
        try { return p.Id; } catch { return -1; }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { /* best-effort */ }
    }
}
