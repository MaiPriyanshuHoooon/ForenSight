using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace ForenSight.Modules.Common;

/// <summary>
/// Reader for Apple's XML property list encoding, producing the SAME object model as
/// <see cref="BinaryPlist"/> so callers need not care which encoding a file happens to use.
///
/// The input is untrusted target data (Planning.md §0.2): DTD processing is disabled and the
/// XML resolver is null, so a plist's DOCTYPE cannot be used to pull in an external entity, and
/// nesting depth is bounded against a deeply-recursive hostile document.
/// </summary>
internal static class XmlPlist
{
    private const int MaxDepth = 64;

    public static object? Parse(byte[] data)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Ignore,
            XmlResolver = null,
            IgnoreWhitespace = true,
            IgnoreComments = true,
        };

        XDocument doc;
        try
        {
            using var ms = new MemoryStream(data, writable: false);
            using var reader = XmlReader.Create(ms, settings);
            doc = XDocument.Load(reader);
        }
        catch (XmlException ex)
        {
            throw new InvalidDataException($"Malformed XML plist: {ex.Message}", ex);
        }

        var root = doc.Root;
        if (root is null)
            return null;
        // <plist> wraps a single value; some fragments omit the wrapper.
        var value = root.Name.LocalName == "plist" ? root.Elements().FirstOrDefault() : root;
        return value is null ? null : ParseValue(value, 0);
    }

    private static object? ParseValue(XElement element, int depth)
    {
        if (depth > MaxDepth)
            throw new InvalidDataException("XML plist nesting too deep.");

        switch (element.Name.LocalName)
        {
            case "dict":
                var dict = new Dictionary<string, object?>(StringComparer.Ordinal);
                string? pendingKey = null;
                foreach (var child in element.Elements())
                {
                    if (child.Name.LocalName == "key")
                    {
                        pendingKey = child.Value;
                        continue;
                    }
                    if (pendingKey is null)
                        continue; // value with no preceding <key> — malformed, skip rather than throw
                    dict[pendingKey] = ParseValue(child, depth + 1);
                    pendingKey = null;
                }
                return dict;

            case "array":
                return element.Elements().Select(e => ParseValue(e, depth + 1)).ToList();

            case "string":
                return element.Value;

            case "integer":
                return long.TryParse(element.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var i) ? i : null;

            case "real":
                return double.TryParse(element.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) ? d : null;

            case "true":
                return true;

            case "false":
                return false;

            case "date":
                return DateTimeOffset.TryParse(element.Value, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt)
                    ? dt
                    : null;

            case "data":
                try { return Convert.FromBase64String(element.Value); }
                catch (FormatException) { return null; }

            default:
                return null;
        }
    }
}
