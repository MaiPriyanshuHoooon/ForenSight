using System.Runtime.InteropServices;
using System.Text.Json.Serialization;

namespace ForenSight.Core;

/// <summary>The host operating system the tool is running on.</summary>
// Serializes as its string name (report-data-contract.md: HostOs is "Windows"|"MacOS"|
// "Linux"|"Unknown", the frontend only ever parses the string form), matching how
// FactClassification/FootprintKind already carry this converter.
[JsonConverter(typeof(JsonStringEnumConverter<HostOs>))]
public enum HostOs
{
    Unknown = 0,
    Windows,
    MacOS,
    Linux,
}

/// <summary>
/// Runtime OS detection. The single place OS is resolved — nothing downstream
/// (CLI, GUI, collectors) hardcodes an OS check; they filter via the registry
/// against <see cref="Current"/> (Planning.md §2.4, §5).
/// </summary>
public static class HostOsDetector
{
    /// <summary>The detected host OS, resolved once at process start.</summary>
    public static HostOs Current { get; } = Detect();

    private static HostOs Detect()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return HostOs.Windows;
        if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) return HostOs.MacOS;
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) return HostOs.Linux;
        return HostOs.Unknown;
    }
}
