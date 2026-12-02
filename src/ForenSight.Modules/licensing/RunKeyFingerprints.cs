using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// SHA-256 fingerprints of the AES keys this process itself used this run (licence KEK, entitlement content key, content-index key),
/// so a memory key scan can drop ForenSight's own key material instead of printing it (Gateway #29 Q13). Holds fingerprints only:
/// no member returns, copies or exposes a key. A fingerprint is a one-way hash of a 256-bit key and cannot be used to recover it.
/// </summary>
internal static class RunKeyFingerprints
{
    private static readonly ConcurrentDictionary<string, byte> Seen = new(StringComparer.Ordinal);

    /// <summary>Records the fingerprint of a key being used right now; the key itself is not kept.</summary>
    internal static void Note(ReadOnlySpan<byte> key) => Seen[Convert.ToHexString(SHA256.HashData(key))] = 0;

    /// <summary>True when <paramref name="key"/> is one of this run's own keys.</summary>
    internal static bool IsOwn(ReadOnlySpan<byte> key) => Seen.ContainsKey(Convert.ToHexString(SHA256.HashData(key)));

    internal static int Count => Seen.Count;
}
