using System.Globalization;
using System.Text;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile;

/// <summary>
/// phone/evidence-manifest.csv: one row per file ForenSight read from the phone, with the SHA-256 of the exact bytes it parsed.
/// A CSV in the case folder only (SHA256SUMS.txt covers it), never a fact.
/// </summary>
internal sealed class PhoneEvidenceManifest(string caseRoot, string fileName = PhoneEvidenceManifest.FileName)
{
    public const string FileName = "evidence-manifest.csv";
    private const string Header = "Phone Path,Object Hashed,SHA-256,Size (bytes),Stored As,Used For";

    private sealed record Row(string PhonePath, string ObjectHashed, string Sha256, string Size, string StoredAs, string UsedFor);

    private readonly List<Row> _rows = new();

    /// <summary>Case-relative path (forward slashes) of something this run kept; the full path when it lies outside the case folder.</summary>
    public string StoredAs(string path)
    {
        var rel = Path.GetRelativePath(caseRoot, path);
        return (rel.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(rel) ? path : rel).Replace('\\', '/');
    }

    public void Add(string phonePath, string objectHashed, string sha256, long sizeBytes, string? storedAs, string usedFor)
    {
        lock (_rows)
            _rows.Add(new Row(phonePath, objectHashed, sha256, sizeBytes.ToString(CultureInfo.InvariantCulture), storedAs ?? "", usedFor));
    }

    /// <summary>Writes the CSV (rows sorted, so parallel readers give one order) and discloses it; nothing is written when no row exists.</summary>
    public void Write(CollectionContext context, string moduleId, string phoneFolder)
    {
        Row[] rows;
        lock (_rows)
            rows = _rows.OrderBy(r => r.PhonePath, StringComparer.Ordinal).ThenBy(r => r.UsedFor, StringComparer.Ordinal).Distinct().ToArray();
        if (rows.Length == 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"Phone evidence manifest was not written because no file was read from the phone ({fileName}).");
            return;
        }
        try
        {
            Directory.CreateDirectory(phoneFolder);
            var sb = new StringBuilder(Header).Append("\r\n");
            foreach (var r in rows)
                sb.Append(string.Join(',', new[] { r.PhonePath, r.ObjectHashed, r.Sha256, r.Size, r.StoredAs, r.UsedFor }.Select(CsvCell.Quote))).Append("\r\n");
            File.WriteAllText(Path.Combine(phoneFolder, fileName), sb.ToString(), new UTF8Encoding(false));
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Phone evidence manifest lists {rows.Length:N0} file{(rows.Length == 1 ? "" : "s")} read from the phone (phone/{fileName}). It gives where each sits on the phone, what was hashed, its SHA-256 and size, " +
                "where the kept copy is, and what it was used for. A database's SHA-256 is of the decrypted copy that was parsed; that copy lives only in scratch and is deleted at the end of the run, " +
                "so the kept evidence is the encrypted backup file named under Stored As. Listed in SHA256SUMS.txt. A CSV only: it is not a report table and has no artefacts. " +
                "A cell starting with '=', '+', '-', '@', tab or cr is prefixed with an apostrophe so a spreadsheet does not run it.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"Phone evidence manifest could not be written ({fileName}: {ex.GetType().Name}: {ex.Message}).");
        }
    }
}
