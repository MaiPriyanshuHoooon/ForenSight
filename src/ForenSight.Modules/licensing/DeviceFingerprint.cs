using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Licensing;

/// <summary>Neutral result of one per-OS controller-serial read (docs/decisions/licensing.md §7 Q1/Q5).</summary>
/// <param name="Serial">The raw storage-media controller serial, or null if unreadable. NEVER stored or
/// compared in plaintext beyond hashing — only <see cref="DeviceFingerprint.Compute"/> leaves this file.</param>
/// <param name="Source">Human-readable provenance for the footprint log (e.g. "macOS system_profiler SPNVMeDataType, bsd_name disk0").</param>
/// <param name="Note">A disclosure note (resolution used, ceiling hit) for the report, or null.</param>
/// <param name="Medium">Best-effort human-readable vendor/model/size of the medium ("Samsung PSSD T7,
/// 500.11 GB, USB"), for the vendor to sanity-check a licence request against what the customer said
/// they were using. Never load-bearing: it is descriptive only, and a null here never blocks a read.</param>
internal sealed record SerialReadResult(string? Serial, string Source, string? Note = null, string? Medium = null)
{
    public bool Readable => !string.IsNullOrWhiteSpace(Serial);
    public static SerialReadResult Unreadable(string source, string note) => new(null, source, note);
}

/// <summary>
/// The USB-bound device fingerprint (docs/decisions/licensing.md §7 Q1, LOCKED): read the storage-media
/// CONTROLLER serial of the volume the tool binary runs from (survives a filesystem clone, unlike a
/// volume UUID), then <c>SHA-256(serial ‖ salt)</c>. Read-only device query; no plaintext serial is
/// ever persisted or signed — only the fingerprint (§15.3). Per-OS reader selected at RUNTIME (§4): on
/// the wrong OS the reader returns <see cref="SerialReadResult.Unreadable"/>, never throws.
/// </summary>
internal static class DeviceFingerprint
{
    // §17 HOMEWORK: this DEV salt is a build/packaging constant (docs/decisions/licensing.md §7 Q1 /
    // Planning.md §17). The real salt is generated + kept with the lab signing station and swapped in at
    // packaging; changing it re-keys every fingerprint (so it must match the salt used when licences were
    // issued). Committed here only so dev/test builds produce a stable fingerprint. NOT a secret that
    // provides security on its own — the binding strength is the controller serial, not salt secrecy.
    private const string DevSalt = "/3Eg84CSLOPUPWOulXClYdHPNznSbwdFhAiFRIXCl/4=";

    /// <summary>SHA-256(serial ‖ salt), lowercase hex. The only value that leaves the serial read.</summary>
    public static string Compute(string serial)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(serial + DevSalt));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    /// <summary>
    /// Canonical form of a USB iSerialNumber (the anchor for ANY USB-attached medium, on every OS), so one
    /// stick yields one fingerprint whether macOS, Windows or Linux read it: trimmed and upper-cased
    /// (invariant). Upper-casing because USB serials are ASCII and Windows device instance IDs, which carry
    /// the serial there, are compared case-insensitively by PnP — case cannot be trusted across stacks.
    /// Idempotent for the already-upper-case serials in the issuance ledger. Non-USB media never pass
    /// through here: their derivation is unchanged so every existing internal/VM-disk licence still binds.
    /// </summary>
    public static string? CanonicalUsbSerial(string? raw)
    {
        var s = raw?.Trim().ToUpperInvariant();
        return string.IsNullOrEmpty(s) ? null : s;
    }

    /// <summary>The 32 raw fingerprint bytes (HKDF IKM for the entitlement KEK, Q8).</summary>
    public static byte[] ComputeBytes(string serial) =>
        SHA256.HashData(Encoding.UTF8.GetBytes(serial + DevSalt));

    /// <summary>
    /// Read the tool-media controller serial for the CURRENT host. Only macOS is runtime-verifiable on
    /// this dev host; Windows/Linux paths are runtime-OS-gated and honestly return Unreadable on the
    /// wrong OS (their real readers are fixture-tested, §17-hardware-verified).
    /// </summary>
    public static async Task<SerialReadResult> ReadToolMediaSerialAsync(FootprintLog footprint, CancellationToken ct)
    {
        // The binary is running FROM this medium, so its serial cannot change for the life of the process:
        // read it once (the Windows read spawns PowerShell, ~5 s) and replay its footprint into every later caller.
        Task<(SerialReadResult Result, IReadOnlyList<FootprintEntry> Footprint)> read;
        lock (MemoGate)
            read = _memo ??= ReadOnceAsync();
        var (result, entries) = await read.WaitAsync(ct);
        if (!result.Readable)
        {
            // Never memoise a failure: the next gate retries the live read, so it still fails closed on its own evidence.
            lock (MemoGate)
                if (ReferenceEquals(_memo, read))
                    _memo = null;
        }
        foreach (var e in entries)
            footprint.Record(e.Kind, e.ModuleId,
                $"{e.Detail} [performed once for this process at {e.TimestampUtc:HH:mm:ss.fff}Z and reused]");
        return result;
    }

    /// <summary>Cache-only peek: the memoised serial if a read already COMPLETED and succeeded, else null. Never starts a read (no spawn, no wait).</summary>
    public static SerialReadResult? TryGetMemoised()
    {
        Task<(SerialReadResult Result, IReadOnlyList<FootprintEntry> Footprint)>? m;
        lock (MemoGate) m = _memo;
        return Peek(m);
    }

    internal static SerialReadResult? Peek(Task<(SerialReadResult Result, IReadOnlyList<FootprintEntry> Footprint)>? m) =>
        m is { IsCompletedSuccessfully: true } && m.Result.Result.Readable ? m.Result.Result : null;

    private static readonly object MemoGate = new();
    private static Task<(SerialReadResult, IReadOnlyList<FootprintEntry>)>? _memo;

    /// <summary>Start the serial read in the background (the GUI calls this at launch) so the scan's
    /// licence gate finds it already done instead of waiting on it.</summary>
    public static void Prewarm() => _ = ReadToolMediaSerialAsync(new FootprintLog(), CancellationToken.None);

    private static async Task<(SerialReadResult, IReadOnlyList<FootprintEntry>)> ReadOnceAsync()
    {
        var own = new FootprintLog();
        var result = await ReadLiveAsync(own, CancellationToken.None);
        return (result, own.Snapshot());
    }

    private static async Task<SerialReadResult> ReadLiveAsync(FootprintLog footprint, CancellationToken ct)
    {
        // The "USB" the licence binds to is the volume the running binary lives on (OUTRIDER BYOD model):
        // resolve it from the binary's own path, never a hardcoded absolute path (§3).
        var toolDir = AppContext.BaseDirectory;
        return HostOsDetector.Current switch
        {
            HostOs.MacOS => await SerialReaderMacOs.ReadAsync(toolDir, footprint, ct),
            HostOs.Windows => await SerialReaderWindows.ReadAsync(toolDir, footprint, ct),
            HostOs.Linux => SerialReaderLinux.Read(toolDir, footprint),
            _ => SerialReadResult.Unreadable("no reader", $"no controller-serial reader for {HostOsDetector.Current}"),
        };
    }
}
