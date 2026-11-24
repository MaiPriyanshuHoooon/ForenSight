namespace ForenSight.Core;

/// <summary>
/// The Gateway #10 (docs/decisions/content-search-index.md §6) persisted content-search-index export
/// seam. Core holds only this interface so <see cref="ScanRunner"/> can drive the export without Core
/// depending on the crypto/SQLite-FTS5 build (which lives in ForenSight.Modules) — exactly the
/// <see cref="ILicenseGate"/> pattern.
///
/// The CLI/GUI constructs a concrete exporter ONLY when the operator opted in (Lab Mode + an explicit
/// <c>--export-index</c>, Q3) and passes it here; a null exporter means "no index this run". The
/// export writes a single <c>content-index.fts.db</c> to <paramref name="outputDirectory"/> — the one
/// permitted persistent-write channel (§0). It never touches the target/evidence drive, and the
/// ephemeral <c>:memory:</c> fact store is unaffected — the index is built from the already-materialised
/// <paramref name="facts"/> list, then wiped-of-scratch and sealed (Q7 encryption-at-rest).
/// </summary>
public interface IContentIndexExporter
{
    /// <summary>Build an FTS5 index over <paramref name="facts"/>, stamp it with the currency metadata
    /// from <paramref name="metadata"/>, seal it (AES-256-GCM envelope), and write the single sealed
    /// <c>.db</c> to <paramref name="outputDirectory"/>. Every side effect (index path, byte size, its
    /// own SHA-256, that it holds extracted evidence content at rest, the encryption key class, and
    /// confirmation the :memory: store still wipes) is disclosed via <paramref name="footprint"/> (§3).</summary>
    Task ExportAsync(
        IReadOnlyList<Fact> facts,
        ScanMetadata metadata,
        string outputDirectory,
        FootprintLog footprint,
        CancellationToken cancellationToken);
}
