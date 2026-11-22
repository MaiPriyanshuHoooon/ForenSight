using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

// Gateway #21 §5.2: storage roots come from config files, never a `docker`/`podman` shell-out.
internal static class LinuxContainerPaths
{
    public const string DefaultDockerRoot = "/var/lib/docker";
    public const string DefaultPodmanRootfulRoot = "/var/lib/containers/storage";
    public const string RootlessRelative = ".local/share/containers/storage";

    public static string ResolveDockerRoot(string moduleId, CollectionContext context) =>
        ReadJsonOverride("/etc/docker/daemon.json", "data-root", DefaultDockerRoot, moduleId, context);

    public static string ResolvePodmanRootfulRoot(string moduleId, CollectionContext context) =>
        ReadGraphroot("/etc/containers/storage.conf", DefaultPodmanRootfulRoot, moduleId, context);

    public static string ResolvePodmanRootlessRoot(string home, string moduleId, CollectionContext context) =>
        ReadGraphroot(Path.Combine(home, ".config", "containers", "storage.conf"),
            // Split first: a '/'-joined constant passed whole to Path.Combine leaves mixed separators off-Linux.
            Path.Combine(home, Path.Combine(RootlessRelative.Split('/'))), moduleId, context);

    private static string ReadJsonOverride(string configPath, string key, string fallback, string moduleId, CollectionContext context)
    {
        if (!File.Exists(configPath))
            return fallback;
        try
        {
            using var stream = ReadOnlyOpen.Open(configPath);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream, 1024 * 1024);
            using var doc = JsonDocument.Parse(bytes);
            var value = JsonHelpers.GetString(doc.RootElement, key);
            if (string.IsNullOrWhiteSpace(value))
                return fallback;
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Containers: the storage folder is set to '{value}' in '{configPath}'. The default is '{fallback}'.");
            return value;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Containers: could not read '{configPath}'. The file is unreadable or damaged ({ex.GetType().Name}); the default '{fallback}' is used.");
            return fallback;
        }
    }

    private static string ReadGraphroot(string configPath, string fallback, string moduleId, CollectionContext context)
    {
        if (!File.Exists(configPath))
            return fallback;
        try
        {
            var sections = LinuxIniParser.Parse(ReadOnlyOpen.ReadLines(configPath));
            var value = sections.GetValueOrDefault("storage")?.GetValueOrDefault("graphroot")?.Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(value))
                return fallback;
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Containers: the storage folder is set to '{value}' in '{configPath}'. The default is '{fallback}'.");
            return value;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Containers: could not read '{configPath}'. The error was {ex.GetType().Name}; the default '{fallback}' is used.");
            return fallback;
        }
    }
}
