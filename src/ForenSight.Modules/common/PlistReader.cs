using System.Xml;
using System.Xml.Linq;

namespace ForenSight.Modules.Common;

/// <summary>
/// Unified plist reader for Gateway #15 phase-2a (macOS artifacts): dispatches to the existing
/// <see cref="BinaryPlist"/> parser for <c>bplist00</c>-magic files, else parses Apple's XML plist
/// format into the SAME object shape (<c>Dictionary&lt;string, object?&gt;</c> / <c>List&lt;object?&gt;</c>
/// / <c>string</c> / <c>bool</c> / <c>long</c> / <c>double</c> / <c>DateTimeOffset</c> / <c>byte[]</c>)
/// so every macOS sub-collector can consume either on-disk format through one call, exactly the
/// reuse the gateway brief asks for (macOS system files — LaunchDaemons, emond rules — are commonly
/// XML; app/state files — login items, Shared File List — are commonly binary).
///
/// Every input is untrusted target data (§4.3): bounded by the caller via
/// <see cref="BoundedFileReader"/>, DTD/external-entity resolution is disabled (no network, no
/// surprise expansion), and a malformed/hostile document degrades to an exception the caller's
/// own per-file isolation (RunTier / try-catch) already contains — never a crash of the module.
/// </summary>
internal static class PlistReader
{
    private static readonly byte[] BplistMagic = "bplist00"u8.ToArray();
    private const int MaxDepth = 64; // guards a maliciously deep/self-nested XML tree, same ceiling BinaryPlist uses.

    public static object? ParseAny(byte[] data)
    {
        if (data.Length >= 8 && data.AsSpan(0, 8).SequenceEqual(BplistMagic))
            return BinaryPlist.Parse(data);
        return ParseXml(data);
    }

    private static object? ParseXml(byte[] data)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Ignore,
            XmlResolver = null,
            MaxCharactersFromEntities = 0,
        };
        using var ms = new MemoryStream(data);
        using var reader = XmlReader.Create(ms, settings);
        var doc = XDocument.Load(reader);
        var root = doc.Root?.Elements().FirstOrDefault(); // <plist version="1.0">ROOT</plist>
        return root is null ? null : ParseElement(root, depth: 0);
    }

    private static object? ParseElement(XElement el, int depth)
    {
        if (depth > MaxDepth)
            throw new InvalidDataException("XML plist object graph too deep.");

        switch (el.Name.LocalName)
        {
            case "dict":
            {
                var dict = new Dictionary<string, object?>();
                var children = el.Elements().ToList();
                for (var i = 0; i + 1 < children.Count; i += 2)
                {
                    if (children[i].Name.LocalName != "key")
                        continue;
                    dict[children[i].Value] = ParseElement(children[i + 1], depth + 1);
                }
                return dict;
            }
            case "array":
                return el.Elements().Select(c => ParseElement(c, depth + 1)).ToList();
            case "string":
                return el.Value;
            case "true":
                return true;
            case "false":
                return false;
            case "integer":
                return long.TryParse(el.Value, out var l) ? l : 0L;
            case "real":
                return double.TryParse(el.Value, out var d) ? d : 0.0;
            case "date":
                return DateTimeOffset.TryParse(el.Value, out var dt) ? dt : (DateTimeOffset?)null;
            case "data":
                try { return Convert.FromBase64String(el.Value.Trim()); }
                catch (FormatException) { return null; }
            default:
                return null; // unknown element — degrade rather than throw
        }
    }
}
