using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace ForenSight.Core;

/// <summary>
/// SHA-256 of each sidecar reference file, computed ONCE per scan and shared by every analyzer that
/// discloses loading it. Measured on a real Mac: the 2.33 GB NSRL index was hashed from the USB by two
/// analyzers in turn — 77 s of a 155 s Live Triage. Hashing starts in the background when the scan
/// starts, so it overlaps collection (which reads the target, a different device) instead of
/// following it. Per scan, never per process: the digest is an integrity record of THIS run's inputs.
/// </summary>
public sealed class SidecarDigests
{
    private readonly ConcurrentDictionary<string, Lazy<Task<string>>> _byPath = new(StringComparer.Ordinal);

    /// <summary>Begin hashing every file under the sidecar's hashsets/ folder — the only large inputs.</summary>
    public static SidecarDigests StartFor(string sidecarBaseDirectory, bool includeKnownGood = true)
    {
        var digests = new SidecarDigests();
        var hashsets = Path.Combine(sidecarBaseDirectory, "hashsets");
        try
        {
            if (Directory.Exists(hashsets))
                foreach (var file in Directory.EnumerateFiles(hashsets, "*", SearchOption.AllDirectories))
                    if (!Path.GetFileName(file).StartsWith("._", StringComparison.Ordinal)
                        && (includeKnownGood || !file.Contains(Path.DirectorySeparatorChar + "known-good" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
                        _ = digests.Get(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An unlistable sidecar just means each file is hashed on demand instead.
        }
        return digests;
    }

    /// <summary>The file's SHA-256 (lowercase hex), or "(unreadable: …)" — started now if not already running.</summary>
    public Task<string> Get(string path) =>
        _byPath.GetOrAdd(Path.GetFullPath(path), p => new Lazy<Task<string>>(() => Task.Run(() => Compute(p)))).Value;

    /// <summary>Records a digest the caller already computed from its own single read of the file, so Get does not read it again.</summary>
    public void Prime(string path, string sha256Lower) =>
        _byPath.TryAdd(Path.GetFullPath(path), new Lazy<Task<string>>(Task.FromResult(sha256Lower)));

    public static string Compute(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"(unreadable: {ex.GetType().Name})";
        }
    }
}
