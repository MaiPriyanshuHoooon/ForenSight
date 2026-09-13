using ForenSight.Core;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Was this file put here by the distribution, or by a person?
///
/// dpkg answers that on disk, without invoking a package manager: <c>/var/lib/dpkg/info/&lt;pkg&gt;.list</c>
/// records every path a package owns, and <c>&lt;pkg&gt;.md5sums</c> records the checksum of the content
/// it shipped. A file that is package-owned AND still byte-identical to what shipped is distribution
/// plumbing nobody has touched. Anything else — not owned by any package, or owned and since edited —
/// is something a person did, which is the whole question CLAUDE.md §1a asks.
///
/// This is the Linux counterpart of the macOS ownership win, and it obeys §1b for the same reason:
/// the signal describes the OBJECT (who shipped this file, and is it still what they shipped), never
/// the writer of a record. MEASURED on the real Ubuntu 26.04 host: of 337 collected systemd units,
/// 323 were package-owned and unmodified and 14 were not — including the seeded
/// <c>forensight-seed.service</c>. Zero modified units, zero false negatives on the seeded ground truth.
///
/// TWO TRAPS, both measured on that host and both handled here rather than discovered later:
///
/// 1. <b>usr-merge.</b> <c>/lib</c> is a symlink to <c>usr/lib</c> and dpkg records whichever spelling
///    the package used, so a lookup of the literal collected path alone misses. Both spellings are
///    tried (see <see cref="Twins"/>).
/// 2. <b>Masking resolves to /dev/null.</b> <c>realpath("/lib/systemd/system/sudo.service")</c> returns
///    <c>/dev/null</c> on this host: systemd masks a unit by symlinking it there. Following the link
///    would hash /dev/null, match nothing, and silently classify a DELIBERATE ADMINISTRATOR ACTION as
///    an unreadable file. Masking is detected first and reported as its own verdict — never resolved
///    through. This is why no <c>realpath</c> is used anywhere in the lookup.
///
/// On a non-dpkg distribution (Fedora, Arch, SUSE) the index is absent and every verdict degrades to
/// <see cref="DpkgVerdict.NoPackageDatabase"/>, which callers must treat as KEEP. A filter that cannot
/// prove a file is distribution-shipped must never exclude it.
/// </summary>
internal static class DpkgFileOwnership
{
    private const string InfoDir = "/var/lib/dpkg/info";

    /// <summary>Builds the index from a single pass over dpkg's on-disk metadata, keeping only the
    /// paths <paramref name="keep"/> accepts. Callers ask about a few hundred files, and the full
    /// database is ~210,000 paths on an ordinary desktop — filtering during the read keeps this
    /// proportional to the caller's question rather than to the size of the installation.</summary>
    public static DpkgIndex Build(Func<string, bool> keep, CollectionContext context, string moduleId, string subArtifact)
    {
        if (!Directory.Exists(InfoDir))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: '{InfoDir}' does not exist — this is not a dpkg-based distribution, so " +
                "package ownership could NOT be tested and NOTHING was excluded on that basis. Every " +
                "record is reported. A filter that cannot prove a file is distribution-shipped must never " +
                "drop it.");
            return DpkgIndex.Unavailable;
        }

        var owner = new Dictionary<string, string>(StringComparer.Ordinal);
        var shippedMd5 = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (var file in Enumerate(InfoDir, "*.list", context, moduleId, subArtifact))
        {
            // "<pkg>.list" or "<pkg>:<arch>.list" — the architecture qualifier is not part of the name.
            var pkg = Path.GetFileNameWithoutExtension(file);
            var arch = pkg.IndexOf(':');
            if (arch > 0) pkg = pkg[..arch];
            foreach (var owned in ReadLines(file))
                if (keep(owned))
                    owner[owned] = pkg;
        }

        foreach (var file in Enumerate(InfoDir, "*.md5sums", context, moduleId, subArtifact))
            foreach (var line in ReadLines(file))
            {
                // "<md5>  usr/share/foo" — two spaces, and the path is recorded WITHOUT its leading slash.
                var cut = line.IndexOf("  ", StringComparison.Ordinal);
                if (cut <= 0 || cut + 2 >= line.Length) continue;
                var path = "/" + line[(cut + 2)..].TrimStart('/');
                if (keep(path))
                    shippedMd5[path] = line[..cut];
            }

        return new DpkgIndex(owner, shippedMd5);
    }

    private static IEnumerable<string> Enumerate(
        string dir, string pattern, CollectionContext context, string moduleId, string subArtifact)
    {
        try
        {
            return Directory.EnumerateFiles(dir, pattern).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"{subArtifact}: listing '{dir}/{pattern}' failed ({ex.GetType().Name}) — package-ownership " +
                "filtering is INCOMPLETE for this run and nothing was excluded on the strength of a partial index.");
            return Array.Empty<string>();
        }
    }

    /// <summary>One unreadable metadata file must never lose the rest of the index.</summary>
    private static IEnumerable<string> ReadLines(string file)
    {
        try
        {
            return File.ReadLines(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Array.Empty<string>();
        }
    }

    /// <summary>The same path as the other half of a usr-merged filesystem spells it. dpkg records
    /// whichever spelling the package declared, and the collector supplies whichever the directory
    /// walk produced, so a lookup has to try both.</summary>
    internal static IEnumerable<string> Twins(string path)
    {
        yield return path;
        foreach (var (bare, merged) in UsrMerge)
        {
            // Both prefixes carry their trailing slash, so the remainder starts AFTER it — slicing at
            // Length-1 instead produced "/usr/lib//systemd/...", which matches nothing in dpkg's index
            // and silently reported every vendor unit as unowned (measured: 328 of 337 kept, not 14).
            if (path.StartsWith(bare, StringComparison.Ordinal))
                yield return string.Concat(merged, path.AsSpan(bare.Length));
            else if (path.StartsWith(merged, StringComparison.Ordinal))
                yield return string.Concat(bare, path.AsSpan(merged.Length));
        }
    }

    private static readonly (string Bare, string Merged)[] UsrMerge =
    {
        ("/lib/", "/usr/lib/"), ("/lib64/", "/usr/lib64/"), ("/bin/", "/usr/bin/"), ("/sbin/", "/usr/sbin/"),
    };
}

/// <summary>What dpkg's on-disk metadata says about one path. Callers KEEP everything except
/// <see cref="PackagedUnmodified"/>.</summary>
internal enum DpkgVerdict
{
    /// <summary>No package claims this path — a person or a non-packaged installer put it here.</summary>
    Unowned,
    /// <summary>Package-owned and byte-identical to what the package shipped. Distribution plumbing.</summary>
    PackagedUnmodified,
    /// <summary>Package-owned and the content has CHANGED since it was installed.</summary>
    PackagedModified,
    /// <summary>A symlink to /dev/null — systemd's spelling of "an administrator masked this unit".</summary>
    Masked,
    /// <summary>Package-owned, but the package recorded no checksum, so "unmodified" cannot be shown.</summary>
    PackagedNoChecksum,
    /// <summary>Owned, but the content could not be read to compare it.</summary>
    Unreadable,
    /// <summary>No dpkg database on this host. Not a verdict about the file.</summary>
    NoPackageDatabase,
}

internal sealed class DpkgIndex
{
    public static readonly DpkgIndex Unavailable = new();

    private readonly Dictionary<string, string>? _owner;
    private readonly Dictionary<string, string>? _shippedMd5;

    private DpkgIndex() { }

    public DpkgIndex(Dictionary<string, string> owner, Dictionary<string, string> shippedMd5)
        => (_owner, _shippedMd5) = (owner, shippedMd5);

    public bool Available => _owner is not null;

    /// <summary>The owning package name, or null when nothing claims the path.</summary>
    public string? OwningPackage(string path)
    {
        if (_owner is null) return null;
        foreach (var candidate in DpkgFileOwnership.Twins(path))
            if (_owner.TryGetValue(candidate, out var pkg))
                return pkg;
        return null;
    }

    public DpkgVerdict Classify(string path)
    {
        if (_owner is null || _shippedMd5 is null)
            return DpkgVerdict.NoPackageDatabase;

        // Checked BEFORE ownership: a masked unit is still owned by its package, and the mask is the
        // evidentially interesting fact about it. Resolving the link instead would hash /dev/null.
        if (IsMaskedToDevNull(path))
            return DpkgVerdict.Masked;

        if (OwningPackage(path) is null)
            return DpkgVerdict.Unowned;

        string? shipped = null;
        foreach (var candidate in DpkgFileOwnership.Twins(path))
            if (_shippedMd5.TryGetValue(candidate, out shipped))
                break;
        if (shipped is null)
            return DpkgVerdict.PackagedNoChecksum;

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var hash = Convert.ToHexString(System.Security.Cryptography.MD5.HashData(stream));
            return string.Equals(hash, shipped, StringComparison.OrdinalIgnoreCase)
                ? DpkgVerdict.PackagedUnmodified
                : DpkgVerdict.PackagedModified;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return DpkgVerdict.Unreadable;
        }
    }

    /// <summary>systemd masks a unit by symlinking it to /dev/null. Only the FINAL component is
    /// resolved — a full realpath would also collapse the usr-merge symlink and lose the spelling the
    /// ownership lookup needs.</summary>
    private static bool IsMaskedToDevNull(string path)
    {
        try
        {
            return new FileInfo(path).ResolveLinkTarget(returnFinalTarget: true)?.FullName == "/dev/null";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }
}
