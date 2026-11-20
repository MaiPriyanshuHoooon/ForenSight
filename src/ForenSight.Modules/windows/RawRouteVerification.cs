using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// The Real-Host Verification Gate's oracle for the raw NTFS route (CLAUDE.md: a broken collector and
/// a correct-but-empty one are indistinguishable, so "it returned something" is not verification).
///
/// Reads every matching file BOTH ways — off the raw volume via <see cref="WindowsRawVolumeReader"/>
/// and through the standard file API — and compares SHA-256. It exists because the two routes overlap
/// on exactly the files that prove the raw route correct: the ~45 NTFS-COMPRESSED but UNLOCKED
/// <c>*.evtx</c> under <c>winevt\Logs</c> can be read either way, so LZNT1 decompression either
/// reproduces the OS's own bytes or it does not. The locked channels (Security/System/Application) can
/// only ever be read raw, which is the point of the raw route and also why they cannot self-verify —
/// their correctness is inherited from the files that CAN be checked both ways.
///
/// Writes nothing, emits no facts, registers no module. Exposed publicly only so the CLI can drive it
/// without <c>InternalsVisibleTo</c>.
/// </summary>
public static class RawRouteVerification
{
    /// <summary>One file read both ways. A hash is null when that route could not read the file at
    /// all — for the API route that is normally an OS lock, which is not a failure but the very
    /// condition the raw route exists to defeat.</summary>
    public sealed record Comparison(string Path, string? RawSha256, string? ApiSha256, long Bytes, string Verdict, string? Layout);

    /// <summary>Read every file matching <paramref name="pattern"/> in <paramref name="directory"/>
    /// by both routes. Returns the per-file comparisons and the raw reader's own footprint disclosures,
    /// which name the reason for every refusal.</summary>
    public static (IReadOnlyList<Comparison> Files, IReadOnlyList<FootprintEntry> Footprint) Run(string directory, string pattern)
    {
        const string moduleId = "verify.rawroute";
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            // The raw reader resolves the volume from TargetPath, so it must name the volume holding
            // the directory under test, not the directory itself.
            TargetPath = Path.GetPathRoot(Path.GetFullPath(directory)) ?? directory,
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
        };

        using var raw = WindowsRawVolumeReader.TryOpen(moduleId, context);
        var results = new List<Comparison>();
        foreach (var path in Directory.EnumerateFiles(directory, pattern).OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            // The API is read on BOTH sides of the raw read. An event-log channel is live: the service
            // can append between the two routes, and a byte difference caused by that is not a decode
            // error. Without this the oracle cannot tell a genuinely wrong decode from a file that
            // simply moved under it — and an oracle that cannot rule out its own noise proves nothing.
            var apiBefore = TryReadViaApi(path);
            var viaRaw = raw?.TryReadFile(moduleId, context, path);
            var apiAfter = TryReadViaApi(path);
            var stable = apiBefore is null == (apiAfter is null)
                         && (apiBefore is null || apiBefore.AsSpan().SequenceEqual(apiAfter!));

            var viaApi = apiAfter;
            var verdict = (viaRaw, viaApi) switch
            {
                (null, null) => "NEITHER",
                (not null, null) => "RAW-ONLY (locked to the file API — the raw route is the only evidence route)",
                (null, not null) => "API-ONLY (the raw route refused — see the Scan Activity Log entry naming this file)",
                _ when viaRaw.AsSpan().SequenceEqual(viaApi) => "MATCH",
                _ when !stable => "CHANGED-DURING-READ (the file was written between the two routes — not comparable)",
                _ => $"differ (first at byte {FirstDifference(viaRaw, viaApi):N0}; raw {viaRaw.Length:N0} vs api {viaApi.Length:N0} bytes)" +
                     $" raw:{Peek(viaRaw, FirstDifference(viaRaw, viaApi))} api:{Peek(viaApi, FirstDifference(viaRaw, viaApi))}",
            };
            // The layout is what turns "these bytes differ" into "this compression unit decoded
            // wrong" — and it is only interpretable next to the layout of a file that MATCHED, so it
            // is computed for every file. It costs no volume read: the $MFT record is already parsed.
            var layout = raw?.ExplainCompression(moduleId, context, path);
            results.Add(new Comparison(path, Sha256(viaRaw), Sha256(viaApi), viaRaw?.LongLength ?? viaApi?.LongLength ?? 0, verdict, layout));
        }
        return (results, footprint.Snapshot());
    }

    private static string? Sha256(byte[]? bytes) => bytes is null ? null : Convert.ToHexString(SHA256.HashData(bytes));

    /// <summary>Null when the file API cannot open it at all — normally an OS lock, which is the very
    /// condition the raw route exists to defeat, not a failure.</summary>
    private static byte[]? TryReadViaApi(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            return BoundedFileReader.ReadAllBytesCapped(stream, WindowsRawVolumeReader.MaxFileBytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>The 24 bytes at an offset, hex — enough to tell a wrong-cluster read (plausible file
    /// content, just from the wrong place) from a failed decode (structure that is not content at all).</summary>
    private static string Peek(byte[] body, long offset)
    {
        var start = (int)Math.Min(offset, body.Length);
        return Convert.ToHexString(body.AsSpan(start, Math.Min(24, body.Length - start)));
    }

    /// <summary>Byte offset where two bodies first disagree — the single most useful number for
    /// locating a decode bug, since it points straight at the compression unit that went wrong.</summary>
    private static long FirstDifference(byte[] a, byte[] b)
    {
        var shared = Math.Min(a.Length, b.Length);
        for (var i = 0; i < shared; i++)
            if (a[i] != b[i])
                return i;
        return shared;
    }
}
