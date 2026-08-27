using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Guard for paths read OUT OF a suspect-controlled config file and then tested for existence.
///
/// A VeraCrypt History.xml volume, a VMware vmInventory config path and a VirtualBox MachineEntry
/// src are all attacker-writable strings. Handing one to File.Exists is not a passive check: on
/// Windows a UNC path makes the SMB redirector resolve an attacker-named host, connect to it, and
/// implicitly authenticate as the scanning account — which under this tool's elevated-only posture
/// is Administrator or SYSTEM. That is three separate failures at once: an outbound connection
/// from a tool required to work with zero network connectivity, the examiner's NetNTLMv2 response
/// handed to a server the suspect chose, and a timestamped tip-off to the suspect that their
/// machine was examined and from which network. The "\\host@SSL\DavWWWRoot\x" form routes over
/// WebDAV/443, so blocking port 445 does not close it.
///
/// A remote path is also a genuinely useful finding — a container on a share is a seizure target —
/// so this reports it rather than dropping it silently.
/// </summary>
internal static class PathLocality
{
    /// <summary>True when probing this path could reach the network rather than local storage.</summary>
    public static bool IsRemote(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        // UNC in either slash form, before any normalisation that might rewrite it.
        var trimmed = path.TrimStart();
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) || trimmed.StartsWith("//", StringComparison.Ordinal))
            return true;

        // A URI scheme (smb:, http:, dav:, ftp:, nfs:) is never a local file to probe.
        var colon = trimmed.IndexOf(':');
        if (colon > 1 && trimmed[..colon].All(char.IsLetter))
            return true;

        try
        {
            var root = Path.GetPathRoot(trimmed);
            if (string.IsNullOrEmpty(root))
                return false;
            // A mapped drive letter is a network path too, and looks entirely local as a string.
            return new DriveInfo(root).DriveType == DriveType.Network;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return false; // unparseable root — the caller's own existence check handles it
        }
    }

    /// <summary>
    /// Whether a suspect-supplied path resolves locally. Returns null — never a probe — for a
    /// remote path, a Windows device path, or an unparseable one, and discloses the refusal.
    /// </summary>
    public static bool? ExistsLocally(string path, string moduleId, string subArtifact, FootprintLog footprint)
    {
        if (string.IsNullOrWhiteSpace(path))
            return null;

        if (path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith(@"\\?\", StringComparison.Ordinal))
            return null;

        if (IsRemote(path))
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: '{path}' is a NETWORK path recorded in a target configuration file. It was NOT " +
                "probed — testing a suspect-supplied UNC/URI path would make this host resolve and authenticate to " +
                "a server the suspect chose, emitting credentials and revealing that this machine was examined. " +
                "Its presence is reported; whether it currently resolves is deliberately unknown. A recorded " +
                "remote path is itself a lead: the data is on a share or server that needs separate legal process.");
            return null;
        }

        try { return File.Exists(path) || Directory.Exists(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}
