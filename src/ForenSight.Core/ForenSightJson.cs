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
public partial class ForenSightJsonContext : JsonSerializerContext
{
}
