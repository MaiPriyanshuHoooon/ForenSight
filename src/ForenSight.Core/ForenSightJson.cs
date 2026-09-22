using System.Text.Json;
using System.Text.Json.Serialization;

namespace ForenSight.Core;

/// <summary>
/// Source-generated JSON (System.Text.Json) so serialization stays reflection-free and
/// NativeAOT-safe (Planning.md §12). Used by the fact store and the CLI report dump.
/// </summary>
[JsonSourceGenerationOptions(WriteIndented = true, DefaultIgnoreCondition = JsonIgnoreCondition.Never)]
[JsonSerializable(typeof(Fact))]
[JsonSerializable(typeof(List<Fact>))]
[JsonSerializable(typeof(List<FootprintEntry>))]
[JsonSerializable(typeof(Dictionary<string, string?>))]
// Gateway #13 smart-match thesaurus (SmartMatch loads the embedded thesaurus.json).
[JsonSerializable(typeof(ThesaurusData))]
// Gateway #18 scan templates (TemplateResolver loads the embedded/USB/literal-path catalogs).
[JsonSerializable(typeof(ScanTemplate))]
[JsonSerializable(typeof(ScanTemplateCatalog))]
// Root object injected into the HTML report's data island (report-data-contract.md).
// Pulls in ScanMetadata, ModuleRun and the HostOs string converter transitively.
[JsonSerializable(typeof(FactTruncation))]
[JsonSerializable(typeof(List<FactTruncation>))]
[JsonSerializable(typeof(ReportPayload))]
// Release-bundle manifest (`triage update apply`, ship plan §1.3).
[JsonSerializable(typeof(BundleManifest))]
// Boot island: the report shell, emitted separately from the per-module facts islands.
[JsonSerializable(typeof(ReportShell))]
public partial class ForenSightJsonContext : JsonSerializerContext
{
}
