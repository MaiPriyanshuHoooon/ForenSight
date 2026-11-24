using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Raw P/Invoke surface for the Windows Live/IoC socket→PID join and process snapshot
/// (docs/decisions/live-ioc.md §0 — ".NET's managed <c>IPGlobalProperties</c> returns connections
/// WITHOUT an owning PID; only <c>GetExtendedTcpTable</c>/<c>GetExtendedUdpTable</c> with
/// <c>MIB_*TABLE_OWNER_PID</c> supply it" — the single fact that makes this module unavoidably
/// per-OS native). Every method here is <see cref="SupportedOSPlatformAttribute"/>-marked and
/// every call site in <see cref="WindowsLiveIocCollector"/> is guarded by
/// <c>OperatingSystem.IsWindows()</c> (the framework-recognized CA1416 guard) so this compiles
/// warning-free on every host OS while never executing off Windows. Struct-layout byte math is
/// deliberately NOT here — see <see cref="WindowsLiveIocParsers"/> for the testable pure parsers;
/// this file only owns the raw buffer round-trip.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WindowsLiveIocInterop
{
    private const uint ErrorInsufficientBuffer = 122;
    private const uint AfInet = 2; // AF_INET — IPv4 only in v1 (IPv6 tables are a disclosed ceiling)
    private const int TcpTableOwnerPidAll = 5; // TCP_TABLE_CLASS
    private const int UdpTableOwnerPid = 1;    // UDP_TABLE_CLASS

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref uint pdwSize, bool bOrder, uint ulAf, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref uint pdwSize, bool bOrder, uint ulAf, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetIpNetTable(IntPtr pIpNetTable, ref uint pdwOutBufLen, bool bOrder);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref ProcessEntry32 lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref ProcessEntry32 lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

    private const uint Th32csSnapProcess = 0x00000002;
    private const uint ProcessQueryLimitedInformation = 0x1000;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public nuint th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    /// <summary>One raw Toolhelp32 process entry: pid/ppid/short exe name (NOT a full path —
    /// <see cref="TryGetFullImagePath"/> resolves that separately).</summary>
    public readonly record struct ToolhelpProcess(uint Pid, uint Ppid, string ExeFile);

    /// <summary>Snapshots the process table via CreateToolhelp32Snapshot. Returns an empty list
    /// (never throws) if the snapshot can't be taken.</summary>
    public static IReadOnlyList<ToolhelpProcess> SnapshotProcesses()
    {
        var results = new List<ToolhelpProcess>();
        var handle = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
        if (handle == IntPtr.Zero || handle == new IntPtr(-1))
            return results;

        try
        {
            var entry = new ProcessEntry32 { dwSize = (uint)Marshal.SizeOf<ProcessEntry32>() };
            if (!Process32FirstW(handle, ref entry))
                return results;
            do
            {
                results.Add(new ToolhelpProcess(entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile));
                entry.dwSize = (uint)Marshal.SizeOf<ProcessEntry32>();
            } while (Process32NextW(handle, ref entry));
        }
        finally
        {
            CloseHandle(handle);
        }
        return results;
    }

    /// <summary>Resolves a PID's full executable path via OpenProcess(QUERY_LIMITED_INFORMATION) +
    /// QueryFullProcessImageNameW. Returns null (never throws) for a protected/exited/inaccessible
    /// process — the Toolhelp32 short name is still available as a fallback to the caller.</summary>
    public static string? TryGetFullImagePath(uint pid)
    {
        var handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
            return null;
        try
        {
            var size = 4096u;
            var sb = new StringBuilder((int)size);
            return QueryFullProcessImageNameW(handle, 0, sb, ref size) ? sb.ToString(0, (int)size) : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    /// <summary>Two-call IPHLPAPI idiom (size probe, then fill) for GetExtendedTcpTable
    /// (IPv4/OWNER_PID_ALL). Returns the raw buffer for <see cref="WindowsLiveIocParsers"/> to
    /// parse, or null on any failure.</summary>
    public static byte[]? TryGetTcpTableV4() => TryGetTable(
        (IntPtr ptr, ref uint size) => GetExtendedTcpTable(ptr, ref size, true, AfInet, TcpTableOwnerPidAll, 0));

    /// <summary>Same idiom for GetExtendedUdpTable (IPv4/OWNER_PID).</summary>
    public static byte[]? TryGetUdpTableV4() => TryGetTable(
        (IntPtr ptr, ref uint size) => GetExtendedUdpTable(ptr, ref size, true, AfInet, UdpTableOwnerPid, 0));

    /// <summary>Same idiom for GetIpNetTable (the ARP cache — passive read, §6 Q2).</summary>
    public static byte[]? TryGetIpNetTable() => TryGetTable(
        (IntPtr ptr, ref uint size) => GetIpNetTable(ptr, ref size, true));

    private delegate uint TableCall(IntPtr buffer, ref uint size);

    private static byte[]? TryGetTable(TableCall call)
    {
        uint size = 0;
        var probe = call(IntPtr.Zero, ref size);
        if (probe != ErrorInsufficientBuffer || size == 0)
            return null;

        var buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            var result = call(buffer, ref size);
            if (result != 0) // NO_ERROR
                return null;
            var managed = new byte[size];
            Marshal.Copy(buffer, managed, 0, (int)size);
            return managed;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }
}
