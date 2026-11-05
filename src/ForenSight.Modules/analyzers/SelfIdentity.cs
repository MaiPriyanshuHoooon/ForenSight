using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>ForenSight's own running binary and output folder, found in the facts themselves (so a replay of saved facts excludes them as the live scan does); the tool never scores itself.</summary>
internal sealed class SelfIdentity
{
    public static readonly SelfIdentity None = new(new HashSet<string>(StringComparer.Ordinal), new HashSet<string>(StringComparer.Ordinal), new List<string>());
    private static readonly string[] PathKeys = { "image", "path", "executable", "binary_path", "target_path", "file_path", "process_path" };
    private readonly HashSet<string> _images, _pids;
    private readonly List<string> _outputs;

    private SelfIdentity(HashSet<string> images, HashSet<string> pids, List<string> outputs) { _images = images; _pids = pids; _outputs = outputs; }

    /// <summary>A scan's own process row is the forensight binary invoked with the mandatory --case-number; its --output value is the folder the run writes to.</summary>
    public static SelfIdentity From(IReadOnlyList<Fact> facts)
    {
        HashSet<string>? images = null, pids = null; List<string>? outs = null;
        foreach (var f in facts)
        {
            if (f.SubArtifact != "Process Snapshot" || f.ModuleId.StartsWith("mobile.", StringComparison.Ordinal)) continue;
            var img = f.Fields.GetValueOrDefault("image");
            var cmd = f.Fields.GetValueOrDefault("cmdline");
            if (string.IsNullOrEmpty(img) || string.IsNullOrEmpty(cmd) || !cmd.Contains(" --case-number", StringComparison.Ordinal)) continue;
            if (!Path.GetFileNameWithoutExtension(img.Replace('\\', '/')).StartsWith("forensight", StringComparison.OrdinalIgnoreCase)) continue;
            (images ??= new(StringComparer.Ordinal)).Add(img);
            if (f.Fields.GetValueOrDefault("pid") is { Length: > 0 } pid) (pids ??= new(StringComparer.Ordinal)).Add(pid);
            var at = cmd.IndexOf("--output ", StringComparison.Ordinal);
            if (at >= 0)
            {
                var rest = cmd[(at + 9)..];
                var end = rest.IndexOf(" --", StringComparison.Ordinal);
                var dir = (end >= 0 ? rest[..end] : rest).Trim().Trim('"').TrimEnd('/', '\\');
                if (dir.Length > 3) (outs ??= new()).Add(dir);
            }
        }
        return images is null ? None : new SelfIdentity(images, pids ?? new(StringComparer.Ordinal), outs ?? new());
    }

    public bool IsSelf(Fact f)
    {
        if (_images.Count == 0) return false;
        if (f.SubArtifact == "Process Snapshot" && f.Fields.GetValueOrDefault("pid") is { } p && _pids.Contains(p) && _images.Contains(f.Fields.GetValueOrDefault("image") ?? "")) return true;
        foreach (var k in PathKeys)
        {
            if (f.Fields.GetValueOrDefault(k) is not { Length: > 0 } v) continue;
            if (_images.Contains(v)) return true;
            foreach (var o in _outputs) if (v.StartsWith(o + "/", StringComparison.Ordinal) || v.StartsWith(o + "\\", StringComparison.Ordinal) || v == o) return true;
        }
        return false;
    }
}
