namespace ForenSight.Modules.Common;

/// <summary>
/// Report-facing LABELS derived from a browser fact's own fields — a host string, a cookie name,
/// an autofill field name. Pure string classification: it reads nothing, scores nothing, and adds
/// no severity, so it stays on the collector side of the collector/analyzer split (CLAUDE.md
/// "Architecture shape"). Its output is an extra COLUMN the report's field-driven filter bar picks
/// up automatically; the underlying raw value is always still emitted beside it.
/// </summary>
internal static class BrowserSemantics
{
    // ponytail: a fixed keyword table, not a domain-intelligence feed. It labels the mainstream
    // sites an examiner scans for first; anything unrecognised is left blank rather than guessed.
    private static readonly (string Category, string[] Needles)[] SiteRules =
    {
        ("Banking / Finance", new[] { "bank", "chase", "wellsfargo", "citi", "hsbc", "barclays", "santander", "icici", "hdfc", "axisbank", "sbi", "kotak", "paypal", "stripe", "wise.com", "revolut", "venmo", "zelle", "cashapp", "westernunion", "moneygram", "creditkarma", "experian", "equifax", "transunion", "americanexpress", "amex", "discover.com", "mastercard", "visa.com", "upi", "paytm", "phonepe", "razorpay" }),
        ("Cryptocurrency", new[] { "binance", "coinbase", "kraken", "kucoin", "bitfinex", "bitstamp", "gemini.com", "crypto.com", "bybit", "okx", "gate.io", "huobi", "bitget", "mexc", "metamask", "trustwallet", "ledger.com", "trezor", "blockchain.com", "blockchair", "etherscan", "bscscan", "opensea", "uniswap", "coinmarketcap", "coingecko", "localbitcoins", "paxful", "wazirx", "coindcx" }),
        ("Cloud Storage", new[] { "drive.google", "docs.google", "dropbox", "onedrive", "icloud", "box.com", "mega.nz", "mega.io", "pcloud", "sync.com", "wetransfer", "mediafire", "4shared", "sharepoint", "s3.amazonaws", "backblaze", "degoo", "terabox" }),
        ("Social Media", new[] { "facebook", "instagram", "twitter", "x.com", "tiktok", "snapchat", "reddit", "linkedin", "pinterest", "tumblr", "threads.net", "mastodon", "bsky", "vk.com", "weibo", "quora", "9gag" }),
        ("Messaging", new[] { "whatsapp", "telegram", "signal.org", "discord", "slack.com", "messenger", "skype", "viber", "wechat", "line.me", "wickr", "session.org", "element.io", "matrix.org" }),
        ("Email / Webmail", new[] { "mail.google", "gmail", "outlook", "hotmail", "live.com", "yahoo.com/mail", "mail.yahoo", "protonmail", "proton.me", "zoho.com/mail", "tutanota", "gmx", "mail.ru", "rediff", "fastmail", "mailinator", "guerrillamail", "temp-mail", "10minutemail" }),
        ("Marketplace / Shopping", new[] { "amazon", "ebay", "etsy", "aliexpress", "alibaba", "flipkart", "walmart", "target.com", "shopify", "wish.com", "temu", "shein", "olx", "craigslist", "gumtree", "mercari" }),
        ("Adult", new[] { "pornhub", "xvideos", "xhamster", "redtube", "youporn", "onlyfans", "chaturbate", "stripchat", "brazzers", "adultfriendfinder", "fansly", "spankbang", "eporner" }),
        ("Dating", new[] { "tinder", "bumble", "hinge.co", "okcupid", "match.com", "grindr", "badoo", "plentyoffish", "pof.com", "ashleymadison", "shaadi", "bharatmatrimony" }),
        ("File Sharing / Torrent", new[] { "thepiratebay", "1337x", "rarbg", "torrent", "nyaa", "yts.", "limetorrents", "kickass", "zippyshare", "rapidgator", "uploaded.net", "usenet", "nzb" }),
        ("Anonymity / VPN", new[] { "torproject", "protonvpn", "nordvpn", "expressvpn", "surfshark", "mullvad", "cyberghost", "windscribe", "hide.me", "ipvanish", "tunnelbear", "duckduckgo" }),
        ("Gaming", new[] { "steampowered", "steamcommunity", "epicgames", "roblox", "minecraft", "battle.net", "playstation", "xbox.com", "nintendo", "riotgames", "ea.com", "ubisoft", "twitch" }),
        ("Government / Identity", new[] { ".gov", ".gov.", "uidai", "incometax", "passport", "dmv.", "irs.gov", "hmrc", "gov.uk", "aadhaar", "digilocker" }),
        ("Job / Professional", new[] { "indeed", "glassdoor", "naukri", "monster.com", "upwork", "fiverr", "freelancer.com" }),
        ("Developer / Code", new[] { "github", "gitlab", "bitbucket", "stackoverflow", "npmjs", "pypi.org", "docker.com", "sourceforge", "pastebin" }),
        ("AI / LLM", new[] { "openai", "chatgpt", "claude.ai", "anthropic", "gemini.google", "perplexity.ai", "midjourney", "huggingface", "copilot.microsoft" }),
        ("Search / Portal", new[] { "google.", "bing.com", "yandex", "baidu", "ecosia", "brave.com/search", "startpage" }),
        ("Media / Streaming", new[] { "youtube", "netflix", "spotify", "hulu", "disneyplus", "primevideo", "hotstar", "soundcloud", "vimeo", "dailymotion" }),
    };

    private static readonly HashSet<string> DocumentExt = new(StringComparer.OrdinalIgnoreCase)
        { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".rtf", ".csv", ".txt", ".epub" };
    private static readonly HashSet<string> ImageExt = new(StringComparer.OrdinalIgnoreCase)
        { ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".tif", ".tiff", ".svg", ".avif", ".ico" };
    private static readonly HashSet<string> MediaExt = new(StringComparer.OrdinalIgnoreCase)
        { ".mp4", ".m4v", ".mov", ".avi", ".mkv", ".webm", ".mp3", ".wav", ".m4a", ".aac", ".flac", ".ogg" };
    private static readonly HashSet<string> ArchiveExt = new(StringComparer.OrdinalIgnoreCase)
        { ".zip", ".rar", ".7z", ".tar", ".gz", ".dmg", ".iso", ".exe", ".msi", ".pkg", ".apk" };

    /// <summary>
    /// "Document" / "Image" / "Media" / "Archive or installer" for a cached URL, from its path
    /// extension — the only classifier available without reading the response body, which this tool
    /// deliberately does not do for cache entries. Null for ordinary page/script/style traffic.
    /// </summary>
    public static string? UrlContentKind(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return null;
        var ext = Path.GetExtension(uri.AbsolutePath);
        if (ext.Length is 0 or > 6)
            return null;
        if (DocumentExt.Contains(ext)) return "Document";
        if (ImageExt.Contains(ext)) return "Image";
        if (MediaExt.Contains(ext)) return "Media";
        if (ArchiveExt.Contains(ext)) return "Archive or installer";
        return null;
    }

    /// <summary>Category label for a cookie host / site domain; null when nothing matches.</summary>
    public static string? SiteCategory(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return null;
        var h = host.TrimStart('.').ToLowerInvariant();
        foreach (var (category, needles) in SiteRules)
            foreach (var needle in needles)
                if (h.Contains(needle, StringComparison.Ordinal))
                    return category;
        return null;
    }

    // Cookie NAMES that mark a signed-in session or carry an account identifier. Only the name is
    // matched — cookie values are never collected — so this says "this host held a logged-in
    // session", never who. Ordered longest-intent-first so 'user' does not shadow 'username'.
    private static readonly (string Needle, string Hint)[] AccountCookieRules =
    {
        ("username", "username cookie"),
        ("user_email", "email-bearing cookie"),
        ("login_email", "email-bearing cookie"),
        ("email", "email-bearing cookie"),
        ("account", "account-id cookie"),
        ("user_id", "account-id cookie"),
        ("userid", "account-id cookie"),
        ("uid", "account-id cookie"),
        ("customer", "account-id cookie"),
        ("member", "account-id cookie"),
        ("profile", "account-id cookie"),
        ("logged_in", "signed-in session"),
        ("loggedin", "signed-in session"),
        ("login", "signed-in session"),
        ("remember", "persistent signed-in session"),
        ("sessionid", "signed-in session"),
        ("session", "signed-in session"),
        ("auth", "signed-in session"),
        ("sid", "signed-in session"),
        ("user", "account-id cookie"),
    };

    /// <summary>
    /// What a cookie's NAME (and, where a site puts one there, its PATH) reveals about the account
    /// behind it. Returns null for ordinary analytics/preference cookies.
    /// </summary>
    public static string? AccountHint(string? cookieName, string? cookiePath)
    {
        var hint = (string?)null;
        if (!string.IsNullOrWhiteSpace(cookieName))
        {
            var n = cookieName.ToLowerInvariant();
            foreach (var (needle, label) in AccountCookieRules)
                if (n.Contains(needle, StringComparison.Ordinal)) { hint = label; break; }
        }

        // A scoped path like /users/jdoe or /account/12345 names the account outright.
        var segment = PathAccountSegment(cookiePath);
        if (segment is not null)
            return hint is null ? $"path names account '{segment}'" : $"{hint}; path names account '{segment}'";
        return hint;
    }

    private static readonly string[] PathAccountPrefixes = { "user", "users", "u", "account", "accounts", "profile", "member", "@" };

    private static string? PathAccountSegment(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || path == "/")
            return null;
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < parts.Length; i++)
        {
            if (parts[i].StartsWith('@') && parts[i].Length > 1)
                return parts[i][1..];
            if (i + 1 < parts.Length && PathAccountPrefixes.Contains(parts[i].ToLowerInvariant()))
                return parts[i + 1];
        }
        return null;
    }

    // Query parameter each engine puts the typed search string in. Safari keeps NO search-term
    // table (Chromium's keyword_search_terms has no Safari equivalent), so a Safari search is only
    // ever recoverable by reading it back out of the result page's URL in History.db.
    private static readonly (string HostNeedle, string[] Params)[] SearchEngineRules =
    {
        ("google.", new[] { "q" }),
        ("bing.com", new[] { "q" }),
        ("duckduckgo.com", new[] { "q" }),
        ("search.yahoo.", new[] { "p", "q" }),
        ("ecosia.org", new[] { "q" }),
        ("search.brave.com", new[] { "q" }),
        ("startpage.com", new[] { "query", "q" }),
        ("yandex.", new[] { "text" }),
        ("baidu.com", new[] { "wd", "word" }),
        ("youtube.com", new[] { "search_query" }),
        ("amazon.", new[] { "k", "field-keywords" }),
        ("ebay.", new[] { "_nkw" }),
        ("reddit.com", new[] { "q" }),
        ("twitter.com", new[] { "q" }),
        ("x.com", new[] { "q" }),
        ("perplexity.ai", new[] { "q" }),
        ("flipkart.com", new[] { "q" }),
    };

    /// <summary>
    /// The search string a result-page URL was produced by, plus the engine that served it —
    /// (null, null) when the URL is not a recognised search. Percent-escapes and '+' are decoded,
    /// so the term reads as the suspect typed it.
    /// </summary>
    public static (string? Term, string? Engine) SearchTermFromUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri))
            return (null, null);
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            return (null, null);

        var host = uri.Host.ToLowerInvariant();
        var rule = SearchEngineRules.FirstOrDefault(r => host.Contains(r.HostNeedle, StringComparison.Ordinal));
        if (rule.Params is null || uri.Query.Length <= 1)
            return (null, null);

        foreach (var pair in uri.Query[1..].Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0)
                continue;
            if (!rule.Params.Contains(pair[..eq], StringComparer.OrdinalIgnoreCase))
                continue;
            string term;
            try { term = Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' ')); }
            catch (UriFormatException) { continue; } // malformed escape in target data — skip, never throw
            term = term.Trim();
            if (term.Length > 0)
                return (term, host);
        }
        return (null, null);
    }

    // Chromium's `autofill` table stores the raw HTML form field NAME, which is whatever the site's
    // developer typed — 'identifier', 'q', 'ctl00$txtEmail'. Matched longest-first: 'confirm_email'
    // must not fall through to the bare 'name' rule.
    private static readonly (string Needle, string Category)[] AutofillFieldRules =
    {
        ("street", "Street address"), ("address", "Street address"), ("addr", "Street address"),
        ("postal", "Postal code"), ("zip", "Postal code"), ("pincode", "Postal code"), ("pin_code", "Postal code"),
        ("city", "City"), ("town", "City"), ("state", "State / region"), ("province", "State / region"), ("country", "Country"),
        ("email", "Email address"), ("e-mail", "Email address"), ("mail", "Email address"),
        ("phone", "Phone number"), ("mobile", "Phone number"), ("tel", "Phone number"), ("contact", "Phone number"),
        ("password", "Password field"), ("passwd", "Password field"), ("pwd", "Password field"),
        ("otp", "One-time code"), ("captcha", "Captcha"),
        ("card", "Payment card"), ("cvv", "Payment card"), ("cvc", "Payment card"), ("expiry", "Payment card"), ("iban", "Bank account"), ("account", "Bank account"), ("ifsc", "Bank account"), ("routing", "Bank account"), ("upi", "Payment handle"), ("vpa", "Payment handle"),
        ("dob", "Date of birth"), ("birth", "Date of birth"), ("age", "Age"), ("gender", "Gender"),
        ("firstname", "Given name"), ("first_name", "Given name"), ("fname", "Given name"),
        ("lastname", "Family name"), ("last_name", "Family name"), ("lname", "Family name"), ("surname", "Family name"),
        ("fullname", "Full name"), ("full_name", "Full name"),
        ("company", "Organisation"), ("organisation", "Organisation"), ("organization", "Organisation"),
        ("identifier", "Username / login ID"), ("username", "Username / login ID"), ("userid", "Username / login ID"),
        ("user_id", "Username / login ID"), ("login", "Username / login ID"), ("uid", "Username / login ID"),
        ("aadhaar", "National ID"), ("ssn", "National ID"), ("passport", "National ID"), ("nid", "National ID"), ("pan", "National ID"),
        ("search", "Search box"), ("query", "Search box"), ("keyword", "Search box"),
        ("name", "Name"), ("user", "Username / login ID"),
    };

    /// <summary>
    /// Human-readable category for a raw HTML autofill field name — 'identifier' reads as
    /// 'Username / login ID' so a table of cryptic developer strings is scannable. Null when the
    /// name says nothing recognisable; the raw `field_name` column always stays beside it.
    /// </summary>
    public static string? AutofillFieldCategory(string? fieldName)
    {
        if (string.IsNullOrWhiteSpace(fieldName))
            return null;
        var n = fieldName.ToLowerInvariant();
        foreach (var (needle, category) in AutofillFieldRules)
            if (n.Contains(needle, StringComparison.Ordinal))
                return category;
        return null;
    }
}
