namespace ForenSight.Modules.Common;

/// <summary>One restored tab recovered from a Chromium SNSS session file.</summary>
internal sealed record SnssTab(
    int TabId, int WindowId, int? TabIndex, string? Url, string? Title,
    DateTimeOffset? LastActive, bool IsActive);

/// <summary>
/// Parser for Chromium's SNSS session files (&lt;profile&gt;/Sessions/Session_*) — the store that
/// holds what was actually open in the browser, which no SQLite artifact records.
///
/// Layout verified byte-for-byte against real Brave and Chrome session files on this host:
///   "SNSS" magic (4 bytes) + int32 version, then a stream of
///   [uint16 size][uint8 command_id][payload of size-1 bytes].
///
/// Commands used (all little-endian; the rest are skipped):
///   0  SetTabWindow            int32 window_id, int32 tab_id
///   2  SetTabIndexInWindow     int32 tab_id,    int32 index
///   6  UpdateTabNavigation     Pickle: uint32 payload_size, int32 tab_id, int32 nav_index,
///                              string url, string16 title  (each string 4-byte aligned)
///   7  SetSelectedNavIndex     int32 tab_id,    int32 nav_index
///   8  SetSelectedTabInIndex   int32 window_id, int32 tab_index
///   21 LastActiveTime          int32 tab_id, int32 pad, int64 microseconds since 1601
///
/// The stream is a REPLAY LOG, not a snapshot: a tab is described by many commands and later ones
/// supersede earlier ones, so every map here is last-write-wins.
///
/// `Tabs_*` files in the same directory belong to the tab-RESTORE service and use a different
/// command numbering; they are deliberately not parsed here rather than parsed with the wrong table.
/// Every field is bounds-checked against the declared payload size, and a command that does not
/// parse cleanly is skipped — hostile or truncated input yields fewer tabs, never wrong ones or an
/// exception.
/// </summary>
internal static class SnssSessionParser
{
    private const long MaxFileBytes = 64 * 1024 * 1024;
    private static readonly DateTimeOffset Epoch1601 = new(1601, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public static IReadOnlyList<SnssTab> Parse(string path)
    {
        byte[] data;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length is < 8 or > MaxFileBytes)
                return Array.Empty<SnssTab>();
            data = new byte[stream.Length];
            if (stream.Read(data, 0, data.Length) != data.Length)
                return Array.Empty<SnssTab>();
        }
        catch (IOException) { return Array.Empty<SnssTab>(); }
        catch (UnauthorizedAccessException) { return Array.Empty<SnssTab>(); }

        if (data[0] != (byte)'S' || data[1] != (byte)'N' || data[2] != (byte)'S' || data[3] != (byte)'S')
            return Array.Empty<SnssTab>();

        var windowByTab = new Dictionary<int, int>();
        var indexByTab = new Dictionary<int, int>();
        var selectedNavByTab = new Dictionary<int, int>();
        var selectedTabInWindow = new Dictionary<int, int>();
        var lastActiveByTab = new Dictionary<int, DateTimeOffset>();
        var navByTab = new Dictionary<int, Dictionary<int, (string Url, string Title)>>();

        var offset = 8;
        while (offset + 2 <= data.Length)
        {
            int size = BitConverter.ToUInt16(data, offset);
            offset += 2;
            if (size == 0 || offset + size > data.Length)
                break;

            var id = data[offset];
            var body = new ReadOnlySpan<byte>(data, offset + 1, size - 1);
            offset += size;

            switch (id)
            {
                case 0 when body.Length >= 8:
                    windowByTab[BitConverter.ToInt32(body[4..8])] = BitConverter.ToInt32(body[..4]);
                    break;
                case 2 when body.Length >= 8:
                    indexByTab[BitConverter.ToInt32(body[..4])] = BitConverter.ToInt32(body[4..8]);
                    break;
                case 7 when body.Length >= 8:
                    selectedNavByTab[BitConverter.ToInt32(body[..4])] = BitConverter.ToInt32(body[4..8]);
                    break;
                case 8 when body.Length >= 8:
                    selectedTabInWindow[BitConverter.ToInt32(body[..4])] = BitConverter.ToInt32(body[4..8]);
                    break;
                case 21 when body.Length >= 16:
                    var stamp = ToWallClock(BitConverter.ToInt64(body[8..16]));
                    if (stamp is not null)
                        lastActiveByTab[BitConverter.ToInt32(body[..4])] = stamp.Value;
                    break;
                case 6:
                    if (TryParseNavigation(body, out var tabId, out var navIndex, out var url, out var title))
                    {
                        if (!navByTab.TryGetValue(tabId, out var navs))
                            navByTab[tabId] = navs = new Dictionary<int, (string, string)>();
                        navs[navIndex] = (url, title);
                    }
                    break;
            }
        }

        var tabs = new List<SnssTab>();
        foreach (var (tabId, navs) in navByTab)
        {
            // The tab shows its SELECTED navigation entry; without one, the furthest-forward entry
            // is the closest available stand-in for "where the tab had got to".
            var navIndex = selectedNavByTab.TryGetValue(tabId, out var sel) && navs.ContainsKey(sel)
                ? sel
                : navs.Keys.Max();
            var (url, title) = navs[navIndex];

            var windowId = windowByTab.GetValueOrDefault(tabId);
            int? tabIndex = indexByTab.TryGetValue(tabId, out var ti) ? ti : null;
            var isActive = tabIndex is not null &&
                           selectedTabInWindow.TryGetValue(windowId, out var activeIndex) &&
                           activeIndex == tabIndex;

            tabs.Add(new SnssTab(tabId, windowId, tabIndex, url, title,
                lastActiveByTab.TryGetValue(tabId, out var la) ? la : null, isActive));
        }

        return tabs.OrderBy(t => t.WindowId).ThenBy(t => t.TabIndex ?? int.MaxValue).ToList();
    }

    // A plausible wall-clock last-active time, or null. Older Chromium wrote kCommandLastActiveTime
    // as base::TimeTicks — a MONOTONIC counter since boot, not an epoch — before switching to
    // base::Time (microseconds since 1601). The two are indistinguishable by type and only tell
    // apart by MAGNITUDE: a real 2020s timestamp is ~1.3e16, while a TimeTicks value is machine
    // uptime, typically 1e10-1e14. Decoding uptime as an epoch produced "1601-01-01T10:54" rows on
    // this host's 2022 Chrome session files. A value outside the plausible window is not a wall
    // clock, so no time is reported for that tab rather than a 1601 date that looks like real data.
    private static readonly DateTimeOffset PlausibleStart = new(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset PlausibleEnd = new(2100, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static DateTimeOffset? ToWallClock(long microsecondsSince1601)
    {
        if (microsecondsSince1601 <= 0 || microsecondsSince1601 > long.MaxValue / 10)
            return null;
        DateTimeOffset value;
        try { value = Epoch1601.AddTicks(microsecondsSince1601 * 10); }
        catch (ArgumentOutOfRangeException) { return null; }
        return value > PlausibleStart && value < PlausibleEnd ? value : null;
    }

    /// <summary>Pickle body of command 6. Strings carry an int32 length and are padded out to the
    /// next 4-byte boundary; the title is UTF-16 and its length counts CHARACTERS, not bytes.</summary>
    private static bool TryParseNavigation(
        ReadOnlySpan<byte> body, out int tabId, out int navIndex, out string url, out string title)
    {
        tabId = 0; navIndex = 0; url = ""; title = "";
        if (body.Length < 16)
            return false;

        var p = 4; // skip the pickle's own uint32 payload-size header
        tabId = BitConverter.ToInt32(body[p..(p + 4)]); p += 4;
        navIndex = BitConverter.ToInt32(body[p..(p + 4)]); p += 4;

        if (!TryReadString(body, ref p, out url) || url.Length == 0)
            return false;
        // A missing/garbled title must not discard a valid URL.
        TryReadString16(body, ref p, out title);
        return navIndex >= 0;
    }

    private const int MaxStringBytes = 64 * 1024;

    private static bool TryReadString(ReadOnlySpan<byte> body, ref int p, out string value)
    {
        value = "";
        if (p + 4 > body.Length)
            return false;
        var length = BitConverter.ToInt32(body[p..(p + 4)]); p += 4;
        if (length < 0 || length > MaxStringBytes || p + length > body.Length)
            return false;
        value = System.Text.Encoding.UTF8.GetString(body[p..(p + length)]);
        p += Align4(length);
        return true;
    }

    private static bool TryReadString16(ReadOnlySpan<byte> body, ref int p, out string value)
    {
        value = "";
        if (p + 4 > body.Length)
            return false;
        var chars = BitConverter.ToInt32(body[p..(p + 4)]); p += 4;
        var bytes = chars * 2;
        if (chars < 0 || bytes > MaxStringBytes || p + bytes > body.Length)
            return false;
        value = System.Text.Encoding.Unicode.GetString(body[p..(p + bytes)]);
        p += Align4(bytes);
        return true;
    }

    private static int Align4(int n) => (n + 3) / 4 * 4;
}
