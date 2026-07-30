namespace ForenSight.Modules.Common;

/// <summary>
/// Shared best-effort comma-joined flag-bit decoder for <c>[Flags]</c> enums backed by a
/// <c>uint32</c> — O5: previously implemented twice with divergent behavior
/// (<c>FsEventsParser.DecodeFlags</c> surfaced any bit NOT covered by a named enum value as
/// <c>unknown_0x...</c> rather than silently dropping it; <c>UsnJrnlCollector.ToFact</c>'s inline
/// LINQ did not carry that "unknown remaining bits" disclosure). Unified here — the raw hex value
/// is always ALSO preserved verbatim on the emitting Fact regardless (this is a convenience label,
/// never the sole record of the bits, per both classes' existing doc comments).
/// </summary>
internal static class FlagsDecoder
{
    public static string Decode<TEnum>(uint flags) where TEnum : struct, Enum
    {
        var names = new List<string>();
        uint remaining = flags;
        foreach (TEnum f in Enum.GetValues<TEnum>())
        {
            uint bit = Convert.ToUInt32(f);
            if (bit != 0 && (bit & remaining) == bit)
            {
                names.Add(f.ToString());
                remaining &= ~bit;
            }
        }
        if (remaining != 0)
            names.Add($"unknown_0x{remaining:x8}");
        return string.Join(",", names);
    }
}
