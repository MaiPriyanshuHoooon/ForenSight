using System.Buffers.Binary;
using System.Text;

namespace ForenSight.Modules.Windows;

// Hand-rolled bounded parser for one ITEMIDLIST shell item (ShellBags BagMRU entries) — W3
// (docs/PRIORITY-BUILD.md, amend Gateway #15). Pure function over ReadOnlySpan<byte>, no I/O.
// Layout verified against libfwsi's public shell-item format docs; the BEEF0004 extension block
// offsets specifically are a best-effort decode flagged in Note — see the class doc in
// ShellBagsCollector.cs for what still needs checking against a real host's shellbags.
internal static class ShellItemParser
{
    // Name is the short/primary decoded name (8.3 or drive/GUID/UNC string); LongName is the
    // BEEF0004 extension block's long Unicode name when present. Note carries any parser-scope
    // limitation or lower-confidence decode — never fabricated, always disclosed alongside the fact.
    public sealed record Parsed(
        byte ItemTypeRaw,
        string? Name,
        string? LongName,
        DateTimeOffset? CreatedUtc,
        DateTimeOffset? AccessedUtc,
        long? MftEntryNumber,
        long? MftSequenceNumber,
        string? Note);

    // A bag path is rooted at one of these, so an unmapped GUID makes EVERY path under it unreadable;
    // the five marked (real host) are the ones actually present on the verification host's own bags.
    private static readonly Dictionary<Guid, string> KnownFolderGuids = new()
    {
        [new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D")] = "This PC",                // real host
        [new Guid("F874310E-B6B7-47DC-BC84-B9E6B38F5903")] = "Home",                   // real host
        [new Guid("59031A47-3F72-44A7-89C5-5595FE6B30EE")] = "User Files",             // real host
        [new Guid("088E3905-0323-4B02-9826-5D99428E115F")] = "Downloads",              // real host
        [new Guid("BFB9D5E0-C6A9-404C-B2B2-AE6DB6AF4968")] = "Downloads",              // real host
        [new Guid("208D2C60-3AEA-1069-A2D7-08002B30309D")] = "Network",
        [new Guid("21EC2020-3AEA-1069-A2DD-08002B30309D")] = "Control Panel",
        [new Guid("645FF040-5081-101B-9F08-00AA002F954E")] = "Recycle Bin",
        [new Guid("B4BFCC3A-DB2C-424C-B029-7FE99A87C641")] = "Desktop",
        [new Guid("374DE290-123F-4565-9164-39C4925E467B")] = "Downloads",
        [new Guid("A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0")] = "Documents",
        [new Guid("D3162B92-9365-467A-956B-92703ACA08AF")] = "Documents",
        [new Guid("24AD3AD4-A569-4530-98E1-AB02F9417AA8")] = "Pictures",
        [new Guid("3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA")] = "Pictures",
        [new Guid("F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A")] = "Videos",
        [new Guid("3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE")] = "Music",
        [new Guid("1CF1260C-4DD0-4EBB-811F-33C572699FDE")] = "Music",
        [new Guid("ED4824AF-DCE4-45A8-81E2-FC7965083634")] = "Public Documents",
        [new Guid("5E6C858F-0E22-4760-9AFE-EA3317B67173")] = "User Profile",
        [new Guid("018D5C66-4533-4307-9B53-224DE2ED1FE6")] = "OneDrive",
        [new Guid("679F85CB-0220-4080-B29B-5540CC05AAB6")] = "Quick Access",
        [new Guid("22877A6D-37A1-461A-91B0-DBDA5AAEBC99")] = "Recent Places",
        [new Guid("B4FB3F98-C1EA-428D-A78A-D1F5659CBA93")] = "Other Users",
        [new Guid("0AC0837C-BBF8-452A-850D-79D08E667CA7")] = "Computer (legacy)",
    };

    private static readonly byte[] Beef0004Signature = { 0x04, 0x00, 0xEF, 0xBE };

    public static Parsed Parse(byte[]? data)
    {
        if (data is null || data.Length < 3)
            return new Parsed(0, null, null, null, null, null, null,
                "item shorter than the minimum 3-byte size+type header — refused.");

        ReadOnlySpan<byte> item = data;
        var type = item[2];

        if (type == 0x1F)
            return ParseRootFolder(item);
        if ((type & 0xF0) == 0x20)
            return ParseVolume(item);
        if (type is >= 0x30 and <= 0x3F or 0xB1)
            return ParseFileEntry(item, type, nameStart: 14,
                note: type == 0xB1
                    ? "type 0xB1 treated as a FileEntry-shaped item on the documented 0x3X heuristic — lower confidence, unverified against a real host sample."
                    : null);
        if (type == 0x74)
            // Vista+ delegate item wrapping a nested shell item; 6/33 of the verification host's bag
            // entries are this type per a native registry dump — this PARSER is not yet host-verified.
            return ParseFileEntry(item, type, nameStart: 4,
                note: "type 0x74 (delegate/property-view) — primary name field not decoded, relying solely on its BEEF0004 long name.");
        if ((type & 0xF0) == 0x40 || type == 0xC3)
            return ParseNetworkLocation(item);
        if (type == 0x00)
            return ParseUsersPropertyView(item);

        return new Parsed(type, null, null, null, null, null, null,
            $"unhandled shell item type 0x{type:X2} — not decoded, no layout attempted.");
    }

    private static Parsed ParseRootFolder(ReadOnlySpan<byte> item)
    {
        if (item.Length < 20)
            return new Parsed(0x1F, null, null, null, null, null, null,
                "root/GUID folder item shorter than its fixed 20-byte layout — refused.");
        var guid = new Guid(item.Slice(4, 16));
        var name = KnownFolderGuids.TryGetValue(guid, out var known) ? known : $"{{{guid.ToString().ToUpperInvariant()}}}";
        return new Parsed(0x1F, name, null, null, null, null, null, null);
    }

    private static Parsed ParseVolume(ReadOnlySpan<byte> item)
    {
        var type = item[2];
        if (item.Length < 4)
            return new Parsed(type, null, null, null, null, null, null, "volume/drive item too short — refused.");
        // Drive-letter ANSI string usually starts right after the type byte, sometimes after one
        // flags byte — try both bounded offsets rather than guess which this hive uses.
        var name = ReadNullTerminatedAnsi(item, 3, item.Length) ?? ReadNullTerminatedAnsi(item, 4, item.Length);
        return new Parsed(type, name, null, null, null, null, null,
            name is null ? "could not locate a drive-letter string in this volume item." : null);
    }

    // Users-property-view item (signature 0xEEBBFE23): its 16-byte known-folder GUID sits at +14.
    private static Parsed ParseUsersPropertyView(ReadOnlySpan<byte> item)
    {
        if (item.Length < 30 || BinaryPrimitives.ReadUInt32LittleEndian(item.Slice(6, 4)) != 0x23FEBBEE)
            return new Parsed(0x00, null, null, null, null, null, null,
                "type 0x00 item without the 0xEEBBFE23 users-property-view signature, or shorter than its " +
                "30-byte fixed prefix — not decoded, no layout attempted.");

        // A 16-byte identifier is the known-folder-GUID form; any other size is a property-store
        // variant this parser deliberately does not decode rather than guess at.
        if (BinaryPrimitives.ReadUInt16LittleEndian(item.Slice(12, 2)) != 16)
            return new Parsed(0x00, null, null, null, null, null, null,
                "users-property-view item carries a non-GUID identifier (property-store variant) — not " +
                "decoded; its raw bytes are preserved in the artifact's item_type_raw only.");

        var guid = new Guid(item.Slice(14, 16));
        var name = KnownFolderGuids.TryGetValue(guid, out var known) ? known : $"{{{guid.ToString().ToUpperInvariant()}}}";
        return new Parsed(0x00, name, null, null, null, null, null,
            KnownFolderGuids.ContainsKey(guid) ? null
                : "users-property-view known-folder GUID is not in this parser's mapping table — the raw " +
                  "GUID is reported verbatim rather than dropped or guessed at.");
    }

    private static Parsed ParseNetworkLocation(ReadOnlySpan<byte> item)
    {
        var type = item.Length > 2 ? item[2] : (byte)0x40;
        if (item.Length < 6)
            return new Parsed(type, null, null, null, null, null, null, "network-location item too short — refused.");
        var name = ReadNullTerminatedAnsi(item, 3, item.Length);
        return new Parsed(type, name, null, null, null, null, null,
            name is null ? "could not locate a UNC/share string in this network-location item." : null);
    }

    private static Parsed ParseFileEntry(ReadOnlySpan<byte> item, byte type, int nameStart, string? note)
    {
        if (item.Length < Math.Max(nameStart, 4))
            return new Parsed(type, null, null, null, null, null, null,
                $"FileEntry-shaped item shorter than its {nameStart}-byte fixed prefix — refused.");

        var declaredSize = BinaryPrimitives.ReadUInt16LittleEndian(item);
        var bound = declaredSize > 0 ? Math.Min(item.Length, declaredSize) : item.Length;

        // Unicode-vs-ANSI primary-name heuristic (0x31 dir/ANSI vs 0x35 dir/Unicode, etc.) —
        // skipped entirely for 0x74, which has no fixed primary-name field this parser trusts.
        string? primaryName = null;
        if (nameStart == 14 && nameStart < bound)
        {
            var unicode = (type & 0x04) != 0;
            primaryName = unicode
                ? ReadNullTerminatedUnicode(item, nameStart, bound)
                : ReadNullTerminatedAnsi(item, nameStart, bound);
        }

        var (created, accessed, mftEntry, mftSeq, longName, extNote) = TryParseBeef0004(item, nameStart, bound);
        var combinedNote = note is null ? extNote : extNote is null ? note : note + " " + extNote;

        return new Parsed(type, primaryName, longName, created, accessed, mftEntry, mftSeq, combinedNote);
    }

    // Scans (rather than computes a fixed offset) for the BEEF0004 magic — the pre-signature
    // padding/alignment varies enough across item variants that several public shellbag parsers
    // take the same scan-then-parse-relative-to-signature approach. Bounded to this item's own
    // declared size either way.
    private static (DateTimeOffset? Created, DateTimeOffset? Accessed, long? MftEntry, long? MftSeq, string? LongName, string? Note)
        TryParseBeef0004(ReadOnlySpan<byte> item, int searchStart, int bound)
    {
        if (searchStart < 0 || searchStart >= bound)
            return (null, null, null, null, null, null);

        var sigOff = -1;
        for (var i = searchStart; i + 4 <= bound; i++)
        {
            if (item[i] == Beef0004Signature[0] && item[i + 1] == Beef0004Signature[1] &&
                item[i + 2] == Beef0004Signature[2] && item[i + 3] == Beef0004Signature[3])
            {
                sigOff = i;
                break;
            }
        }
        if (sigOff < 4)
            return (null, null, null, null, null, null); // no extension block — normal, not every entry has one

        var blockStart = sigOff - 4;
        if (blockStart + 8 > bound)
            return (null, null, null, null, null, null);

        var blockSize = BinaryPrimitives.ReadUInt16LittleEndian(item.Slice(blockStart, 2));
        var version = BinaryPrimitives.ReadUInt16LittleEndian(item.Slice(blockStart + 2, 2));
        var blockEnd = Math.Min(bound, blockStart + Math.Max((int)blockSize, 8));

        DateTimeOffset? created = null, accessed = null;
        if (blockStart + 16 <= blockEnd)
        {
            created = ReadDosDateTime(item, blockStart + 8);
            accessed = ReadDosDateTime(item, blockStart + 12);
        }

        // Cursor walks the version-gated fields in order; offsets confirmed byte-for-byte against a
        // real v9 block on the verification host (C:\Users -> MFT entry 3398, long name at +0x2E).
        long? mftEntry = null, mftSeq = null;
        var cursor = blockStart + 18; // size2+ver2+sig4+created4+accessed4+identifier2
        if (version >= 7)
        {
            if (cursor + 2 + 8 + 8 > blockEnd)
                return (created, accessed, null, null, null,
                    $"BEEF0004 v{version}: block ends before its declared version-7 file-reference fields — refused rather than read past it.");
            cursor += 2;                                                                  // unknown
            var fileRef = BinaryPrimitives.ReadUInt64LittleEndian(item.Slice(cursor, 8)); // MFT file reference
            mftEntry = (long)(fileRef & 0x0000_FFFF_FFFF_FFFF);
            mftSeq = (long)(fileRef >> 48);
            cursor += 8 + 8;                                                              // + unknown trailer
        }
        if (version >= 3)
            cursor += 2;      // long string size
        if (version >= 9)
            cursor += 4;      // unknown
        if (version >= 8)
            cursor += 4;      // unknown

        // Version < 3 carries no long name at all; anything past the block is refused, not guessed.
        var longName = version >= 3 && cursor < blockEnd ? ReadNullTerminatedUnicode(item, cursor, blockEnd) : null;

        var note = $"BEEF0004 v{version}: created/accessed are DOS date-times (2-second resolution, local " +
                   "time on the originating host, not UTC), not Win32 FILETIMEs; MFT reference " +
                   $"{(mftEntry is null ? "absent (block version < 7)" : "present")}; long name " +
                   $"{(longName is null ? "absent" : "decoded")} at the version-gated field offset.";

        return (created, accessed, mftEntry, mftSeq, longName, note);
    }

    private static DateTimeOffset? ReadDosDateTime(ReadOnlySpan<byte> item, int offset)
    {
        if (offset + 4 > item.Length)
            return null;
        var date = BinaryPrimitives.ReadUInt16LittleEndian(item.Slice(offset, 2));
        var time = BinaryPrimitives.ReadUInt16LittleEndian(item.Slice(offset + 2, 2));
        if (date == 0 && time == 0)
            return null;
        var year = 1980 + (date >> 9);
        var month = (date >> 5) & 0xF;
        var day = date & 0x1F;
        var hour = time >> 11;
        var minute = (time >> 5) & 0x3F;
        var second = (time & 0x1F) * 2;
        try { return new DateTimeOffset(new DateTime(year, month, day, hour, minute, second, DateTimeKind.Utc)); }
        catch (ArgumentOutOfRangeException) { return null; } // corrupt DOS timestamp — not fatal
    }

    private static string? ReadNullTerminatedAnsi(ReadOnlySpan<byte> data, int start, int bound)
    {
        if (start < 0 || start >= bound || start >= data.Length)
            return null;
        var limit = Math.Min(bound, data.Length);
        var end = start;
        while (end < limit && data[end] != 0)
            end++;
        return end > start ? Encoding.ASCII.GetString(data.Slice(start, end - start)) : null;
    }

    private static string? ReadNullTerminatedUnicode(ReadOnlySpan<byte> data, int start, int bound)
    {
        if (start < 0 || start + 1 >= bound || start + 1 >= data.Length)
            return null;
        var limit = Math.Min(bound, data.Length);
        var end = start;
        while (end + 1 < limit && !(data[end] == 0 && data[end + 1] == 0))
            end += 2;
        return end > start ? Encoding.Unicode.GetString(data.Slice(start, end - start)) : null;
    }
}
