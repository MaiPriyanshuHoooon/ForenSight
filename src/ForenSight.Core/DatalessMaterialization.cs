using System.Runtime.InteropServices;

namespace ForenSight.Core;

/// <summary>macOS: turns off dataless (iCloud cloud-only) file materialization for the whole process, so no read anywhere can trigger a download.</summary>
internal sealed class DatalessMaterialization
{
    // <sys/resource.h>: IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES = 3, IOPOL_SCOPE_PROCESS = 0, IOPOL_MATERIALIZE_DATALESS_FILES_OFF = 1.
    [DllImport("libc", EntryPoint = "setiopolicy_np", SetLastError = true)]
    private static extern int SetIoPolicy(int type, int scope, int policy);

    public static readonly DatalessMaterialization Process = new(OperatingSystem.IsMacOS(), () => SetIoPolicy(3, 0, 1) == 0 ? 0 : Marshal.GetLastPInvokeError());

    private readonly bool _isMacOS;
    private readonly Func<int> _call;   // returns 0 on success, else errno
    private readonly Lazy<string> _outcome;

    internal DatalessMaterialization(bool isMacOS, Func<int> call)
    {
        _isMacOS = isMacOS;
        _call = call;
        _outcome = new Lazy<string>(Apply);   // thread-safe: the call is made once per process
    }

    /// <summary>The footprint line for this scan (the policy is set on the first call only); null off macOS.</summary>
    public string? Disable() => _isMacOS ? _outcome.Value : null;

    private string Apply()
    {
        int errno;
        try { errno = _call(); }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException) { errno = -1; }
        return errno == 0
            ? "macOS: dataless (cloud-only) file materialization disabled for this process — no read can trigger an iCloud download."
            : $"macOS: FAILED to disable dataless (cloud-only) file materialization (setiopolicy_np {(errno < 0 ? "unavailable" : $"errno {errno}")}). " +
              "The scan continues; Content Extraction still skips dataless files it detects, but another module's read of a cloud-only file could trigger an iCloud download.";
    }
}
