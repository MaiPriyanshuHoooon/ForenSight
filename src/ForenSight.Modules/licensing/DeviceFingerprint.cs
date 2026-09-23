using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Licensing;

/// <summary>Neutral result of one per-OS controller-serial read (docs/gateways/licensing.md §7 Q1/Q5).</summary>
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
/// The USB-bound device fingerprint (docs/gateways/licensing.md §7 Q1, LOCKED): read the storage-media
/// CONTROLLER serial of the volume the tool binary runs from (survives a filesystem clone, unlike a
/// volume UUID), then <c>SHA-256(serial ‖ salt)</c>. Read-only device query; no plaintext serial is
/// ever persisted or signed — only the fingerprint (§15.3). Per-OS reader selected at RUNTIME (§4): on
/// the wrong OS the reader returns <see cref="SerialReadResult.Unreadable"/>, never throws.
/// </summary>
internal static class DeviceFingerprint
{
    // §17 HOMEWORK: this DEV salt is a build/packaging constant (docs/gateways/licensing.md §7 Q1 /
    // Planning.md §17). The real salt is generated + kept with the lab signing station and swapped in at
    // packaging; changing it re-keys every fingerprint (so it must match the salt used when licences were
    // issued). Committed here only so dev/test builds produce a stable fingerprint. NOT a secret that
    // provides security on its own — the binding strength is the controller serial, not salt secrecy.
    private const string DevSalt = "ForenSight-DEV-fingerprint-salt-v1-REPLACE-AT-PACKAGING";

    /// <summary>SHA-256(serial ‖ salt), lowercase hex. The only value that leaves the serial read.</summary>
    public static string Compute(string serial)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(serial + DevSalt));
        return Convert.ToHexString(bytes).ToLowerInvariant();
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
        // The "USB" the licence binds to is the volume the running binary lives on (OUTRIDER BYOD model):
        // resolve it from the binary's own path, never a hardcoded absolute path (§3).
        var toolDir = AppContext.BaseDirectory;
        return HostOsDetector.Current switch
        {
            HostOs.MacOS => await SerialReaderMacOs.ReadAsync(toolDir, footprint, ct),
            HostOs.Windows => SerialReaderWindows.Read(toolDir, footprint),
            HostOs.Linux => SerialReaderLinux.Read(toolDir, footprint),
            _ => SerialReadResult.Unreadable("no reader", $"no controller-serial reader for {HostOsDetector.Current}"),
        };
    }
}
