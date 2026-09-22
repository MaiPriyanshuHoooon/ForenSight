using System.Reflection;

namespace ForenSight.Core;

/// <summary>
/// The build's own identity, read from the assembly rather than hardcoded. Set once in
/// Directory.Build.props (CI overrides it with -p:Version=&lt;tag&gt; for a tagged release).
///
/// This exists because <c>ScanMetadata.ToolVersion</c> was the string literal "1.0.0", so every report
/// the tool had ever produced named the same version no matter which build made it. NIST CFTT
/// validation is per-version and a Daubert challenge turns on exactly that question, so the report
/// naming its own build is evidentiary, not cosmetic.
/// </summary>
public static class BuildInfo
{
    /// <summary>The product version, e.g. "0.9.0". Falls back to "unknown" rather than throwing or
    /// inventing a number — a report that says "unknown" is honest; one that says "1.0.0" when it does
    /// not know is not.</summary>
    public static string ToolVersion { get; } = Resolve();

    private static string Resolve()
    {
        var assembly = typeof(BuildInfo).Assembly;

        // InformationalVersion carries the full <Version> ("0.9.0"); AssemblyVersion is normalised to
        // four parts ("0.9.0.0"), so prefer the former and keep the latter as the fallback.
        var informational = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(informational))
        {
            // Strip a "+<commit-sha>" suffix if a build ever re-enables source-revision stamping.
            var plus = informational.IndexOf('+');
            return plus >= 0 ? informational[..plus] : informational;
        }

        return assembly.GetName().Version?.ToString(3) ?? "unknown";
    }
}
