using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>ForenSight's own running process, binary and output folder, as the runtime reported them (never read from collected facts, which a target controls); the tool never scores itself.</summary>
internal sealed class SelfIdentity
{
    public static readonly SelfIdentity None = new(null);
    private static readonly string[] PathKeys = { "image", "path", "executable", "binary_path", "target_path", "file_path", "process_path" };
    private static readonly StringComparison Cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    private readonly string? _pid, _image, _output;

    private SelfIdentity(RunIdentity? id)
    {
        if (id is null) return;
        _pid = id.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture);
        _image = Norm(id.ImagePath);
        _output = Norm(id.OutputFolder);
    }

    public static SelfIdentity From(RunIdentity? id) => id is null ? None : new SelfIdentity(id);

    private static string Norm(string p) => p.Replace('\\', '/').TrimEnd('/');

    /// <summary>A process row only by exact pid and image path; any other row by the exact binary path or a path inside the output folder.</summary>
    public bool IsSelf(Fact f)
    {
        if (_image is null) return false;
        if (f.SubArtifact == "Process Snapshot" && f.Fields.GetValueOrDefault("pid") == _pid && f.Fields.GetValueOrDefault("image") is { } im && string.Equals(Norm(im), _image, Cmp)) return true;
        foreach (var k in PathKeys)
        {
            if (f.Fields.GetValueOrDefault(k) is not { Length: > 0 } v) continue;
            v = Norm(v);
            if (string.Equals(v, _image, Cmp) || string.Equals(v, _output, Cmp) || v.StartsWith(_output + "/", Cmp)) return true;
        }
        return false;
    }
}
