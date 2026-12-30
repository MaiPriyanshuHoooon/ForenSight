using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>How sensitive the thing is if it is real (the severity ceiling): secrets above financial identifiers above national IDs above contact details above technical identifiers.</summary>
internal enum HitSens { Secret, Financial, NationalId, Contact, Technical }

/// <summary>How sure we are the pattern is real, from the checks it passed: Weak (shape only or a failed check), Plausible (1 point), Validated (2), Confirmed (3+).</summary>
internal enum HitConf { Weak, Plausible, Validated, Confirmed }

internal readonly record struct HitRating(Severity Severity, HitConf Conf, string Confidence, string Basis);

/// <summary>The two-axis hit rule (docs/manual/11-findings-and-severity.md): confidence from validation checks x inherent sensitivity gives the tier; where the hit sits shifts it. Pure functions, no I/O.</summary>
internal static class HitRater
{
    private const Severity L = Severity.Low, M = Severity.Medium, H = Severity.High;

    /// <summary>Tier for a hit in a user's own file: rows are sensitivity, columns are Weak..Confirmed. Never Critical: that tier is reserved for FDE and live IoC.</summary>
    internal static readonly Severity[][] Ladder =
    {
        new[] { L, M, H, H },   // Secret
        new[] { L, L, M, H },   // Financial
        new[] { L, L, M, H },   // NationalId
        new[] { L, L, M, M },   // Contact
        new[] { L, L, L, M },   // Technical
    };

    internal static Severity Tier(HitSens s, HitConf c, bool userFile, Severity cap = Severity.High)
    {
        var t = Ladder[(int)s][(int)c];
        if (!userFile && t > Severity.Low) t--;   // outside a user's own file: one tier down
        return t > cap ? cap : t;
    }

    private static string Label(HitSens s) => s switch { HitSens.Secret => "secret", HitSens.Financial => "financial identifier", HitSens.NationalId => "national ID", HitSens.Contact => "contact detail", _ => "technical identifier" };
    private static string Where(bool userFile, bool outsideHome = false) => !userFile ? "not in a user file" : outsideHome ? "file outside a home folder" : "user document";   // a path outside every home is never called a user document

    private sealed class Pts
    {
        public int N; public bool Veto; public string? Failed; public readonly List<string> Passed = new();
        public void Ok(string what, int p = 1) { N += p; Passed.Add(what); }
        public void Fail(string why) { if (!Veto) { Veto = true; Failed = why; } }
    }

    private static HitRating Finish(HitSens sens, Pts p, bool userFile, Severity cap = Severity.High, bool outsideHome = false)
    {
        var conf = p.Veto ? HitConf.Weak : (HitConf)Math.Min(3, p.N);
        var tier = Tier(sens, conf, userFile, cap);
        var text = p.Veto ? $"weak: failed {p.Failed}" : conf == HitConf.Weak ? "weak: shape only" : $"{conf.ToString().ToLowerInvariant()}: {string.Join(" + ", p.Passed)}";
        var basis = p.Veto ? $"{Label(sens)} · failed check · {Where(userFile, outsideHome)}" : $"{Label(sens)} · {conf.ToString().ToLowerInvariant()} · {Where(userFile, outsideHome)}";
        return new(tier, conf, text, basis);
    }

    // ---- PII ------------------------------------------------------------------------------

    internal static HitSens SensOf(PiiKind k) => k switch
    {
        PiiKind.PrivateKeyBlock or PiiKind.CloudAccessKey or PiiKind.ApiKeySecret or PiiKind.DatabaseCredential or PiiKind.PaymentGatewayKey or PiiKind.SeedPhrase or PiiKind.Jwt => HitSens.Secret,
        PiiKind.CreditCard or PiiKind.Cvv or PiiKind.BankAccount or PiiKind.Iban or PiiKind.UpiId or PiiKind.PaymentGatewayLink or PiiKind.BitcoinAddress or PiiKind.EthereumAddress or PiiKind.SolanaAddress or PiiKind.TronAddress or PiiKind.MoneroAddress => HitSens.Financial,
        PiiKind.IndianAadhaar or PiiKind.IndianPan or PiiKind.Passport or PiiKind.UsSsn or PiiKind.UkNino or PiiKind.Gstin or PiiKind.Ein or PiiKind.VatId or PiiKind.Tin => HitSens.NationalId,
        PiiKind.Email or PiiKind.Phone or PiiKind.SocialHandle or PiiKind.TelegramHandle or PiiKind.OnionAddress => HitSens.Contact,
        _ => HitSens.Technical,   // IP, MAC, GPS, IMEI, ICCID, IFSC, SWIFT
    };

    /// <summary>Kinds that are public by design or a one-sided registry id never exceed Medium however well they validate.</summary>
    private static Severity CapOf(PiiKind k) => k is PiiKind.Jwt or PiiKind.Gstin or PiiKind.Ein or PiiKind.VatId or PiiKind.Tin ? Severity.Medium : Severity.High;

    private const int Radius = 80;

    private static readonly Dictionary<PiiKind, string[]> Extra = new()
    {
        [PiiKind.Email] = new[] { "e-mail", "contact", "reply" },
        [PiiKind.Phone] = new[] { "call", "cell", "fax", "mob", "dial", "helpline" },
        [PiiKind.CreditCard] = new[] { "exp", "valid thru", "cardholder", "payment" },
        [PiiKind.IndianPan] = new[] { "pan card" },
        [PiiKind.UsSsn] = new[] { "ssn", "social security" },
        [PiiKind.UkNino] = new[] { "nino", "national insurance" },
        [PiiKind.IpAddress] = new[] { "ip", "server", "host", "connect", "ssh" },
        [PiiKind.MacAddress] = new[] { "mac address", "hardware address", "bssid", "wifi", "wi-fi", "ethernet" },
        [PiiKind.SocialHandle] = new[] { "follow", "profile", "handle", "username" },
        [PiiKind.CloudAccessKey] = new[] { "aws", "access key", "secret", "credential" },
        [PiiKind.ApiKeySecret] = new[] { "key", "secret", "token", "auth", "bearer" },
        [PiiKind.PrivateKeyBlock] = new[] { "ssh", "pem" },
        [PiiKind.DatabaseCredential] = new[] { "database", "connection", "dsn" },
        [PiiKind.PaymentGatewayKey] = new[] { "stripe", "razorpay", "payment", "secret" },
        [PiiKind.BankAccount] = new[] { "ifsc", "beneficiary", "payee", "holder" },
        [PiiKind.GpsCoordinates] = new[] { "lat", "lon", "latitude", "longitude" },
        [PiiKind.Imei] = new[] { "meid", "esn" },
        [PiiKind.Jwt] = new[] { "bearer", "authorization", "token", "auth" },
    };

    private static readonly string[] IdentityWords = { "name", "dob", "birth", "father", "husband", "address", "issued", "nationality", "validity", "signature" };

    internal static bool HasWord(string window, IEnumerable<string> words)
    {
        foreach (var w in words)
            for (var i = window.IndexOf(w, StringComparison.OrdinalIgnoreCase); i >= 0; i = window.IndexOf(w, i + 1, StringComparison.OrdinalIgnoreCase))
            {
                var before = i == 0 || !char.IsLetter(window[i - 1]);
                var after = i + w.Length >= window.Length || !char.IsLetter(window[i + w.Length]);
                if (before && after) return true;
            }
        return false;
    }

    /// <summary>The text around a match, with the match itself left out so a label inside the pattern is never counted twice.</summary>
    private static string Window(string text, int offset, int len)
    {
        if (string.IsNullOrEmpty(text) || offset < 0 || offset > text.Length) return "";
        var s = Math.Max(0, offset - Radius); var m = Math.Min(text.Length, offset + Math.Max(len, 0)); var e = Math.Min(text.Length, m + Radius);
        return text[s..offset] + " " + text[m..e];
    }

    private static bool Labelled(PiiKind k, string window) =>
        HasWord(window, (KeywordHashAnalyzerModule.ProximityKeywords.TryGetValue(k, out var a) ? a : Array.Empty<string>()).Concat(Extra.TryGetValue(k, out var b) ? b : Array.Empty<string>()));

    /// <summary>Rate one PII hit. <paramref name="text"/> is the field value the hit came from and <paramref name="path"/> the source file, both only for context checks.</summary>
    internal static HitRating RatePii(PiiHit hit, string text, string? fieldName, string? path, bool userFile, bool knownPublic, bool outsideHome = false)
    {
        var sens = SensOf(hit.Kind);
        if (knownPublic) return new(Severity.Low, HitConf.Weak, "weak: known public value (token contract, test card, example)", "known public value");
        if (NoiseReason(hit, text) is { } machinery) return new(Severity.Low, HitConf.Weak, "weak: " + machinery, $"{Label(sens)} · failed check · {Where(userFile, outsideHome)}");
        var v = hit.MatchedValue; var win = Window(text, hit.Offset, v.Length);
        var p = new Pts();
        var lab = Labelled(hit.Kind, win);
        switch (hit.Kind)
        {
            case PiiKind.Phone: Phone(v, win, fieldName, lab, p); break;
            case PiiKind.Email: Email(v, lab, p); break;
            case PiiKind.CreditCard:
                if (!hit.ChecksumValid) p.Fail("Luhn");
                else if (IsSequential(Digits(v))) p.Fail("sequential digits");
                else { p.Ok("Luhn"); if (PiiEngine.HasCardIin(Digits(v))) p.Ok("IIN + length"); if (lab || HasExpiry(win)) p.Ok("context"); }
                break;
            case PiiKind.IndianAadhaar:
                if (!hit.ChecksumValid) { p.Fail("Verhoeff"); break; }
                p.Ok("Verhoeff"); if (lab) p.Ok("label word");
                if (HasWord(win, IdentityWords) || Regex.IsMatch(v, @"^\d{4}[ -]\d{4}[ -]\d{4}$")) p.Ok("ID context");
                break;
            case PiiKind.IndianPan: p.Ok("PAN structure"); if (lab) p.Ok("label word"); if (HasWord(win, IdentityWords)) p.Ok("ID context"); break;
            case PiiKind.Passport: if (lab || v.Contains("passport", StringComparison.OrdinalIgnoreCase)) p.Ok("label word"); if (HasWord(win, IdentityWords)) p.Ok("ID context"); break;
            case PiiKind.UsSsn:
                if (v is "078-05-1120" or "219-09-9999" or "123-45-6789" or "111-11-1111") { p.Fail("documented test SSN"); break; }
                p.Ok("SSA structure"); if (lab) p.Ok("label word"); if (HasWord(win, IdentityWords)) p.Ok("ID context");
                break;
            case PiiKind.UkNino:
                if (Regex.IsMatch(v, @"^(?:QQ|AB|BG|GB|NK|KN|TN|NT|ZZ)", RegexOptions.IgnoreCase) || v.Replace(" ", "").Contains("123456", StringComparison.Ordinal)) { p.Fail("documented test NINO"); break; }
                p.Ok("NINO structure"); if (lab) p.Ok("label word"); if (HasWord(win, IdentityWords)) p.Ok("ID context");
                break;
            case PiiKind.Gstin: if (!hit.ChecksumValid) p.Fail("mod-36"); else { p.Ok("mod-36 + embedded PAN", 2); if (lab) p.Ok("label word"); } break;
            case PiiKind.Ein or PiiKind.VatId or PiiKind.Tin: p.Ok("labelled format"); if (HasWord(win, IdentityWords)) p.Ok("ID context"); break;
            case PiiKind.Iban: if (!hit.ChecksumValid) p.Fail("mod-97"); else { p.Ok("mod-97 + country shape", 2); if (lab) p.Ok("label word"); } break;
            case PiiKind.BankAccount:
                if (IsRepeated(Digits(v))) { p.Fail("repeated digits"); break; }
                p.Ok("labelled account number"); if (lab) p.Ok("bank context"); if (Regex.IsMatch(win, @"\b[A-Z]{4}0[A-Z0-9]{6}\b")) p.Ok("IFSC alongside");
                break;
            case PiiKind.Cvv: p.Ok("labelled code"); if (Regex.IsMatch(win, @"\b\d(?:[ -]?\d){12,18}\b") || HasExpiry(win) || lab) p.Ok("card context"); break;
            case PiiKind.UpiId:
                if (Regex.IsMatch(v, @"^[^@]*(?:x{3,}|\*{2,})", RegexOptions.IgnoreCase) || (Regex.IsMatch(v, @"^\d{10}@") && (IsSequential(Digits(v)) || IsRepeated(Digits(v))))) { p.Fail("masked, sequential or repeated VPA"); break; }
                p.Ok("NPCI-assigned handle"); if (Regex.IsMatch(v, @"^\d{10}@")) p.Ok("mobile-number VPA"); if (lab) p.Ok("label word");
                break;
            case PiiKind.PaymentGatewayLink:
                if (v.StartsWith("upi://", StringComparison.OrdinalIgnoreCase) && Regex.IsMatch(v, @"[?&]pa=[^&@]+@[A-Za-z]{3,20}")) p.Ok("payee VPA present", 2); else p.Ok("payment host");
                if (lab) p.Ok("label word");
                break;
            case PiiKind.BitcoinAddress: if (!hit.ChecksumValid) p.Fail("Base58Check / bech32"); else { p.Ok(v.StartsWith("bc1", StringComparison.OrdinalIgnoreCase) ? "bech32 checksum" : "Base58Check", 2); if (lab) p.Ok("wallet context"); } break;
            case PiiKind.TronAddress: if (!hit.ChecksumValid) p.Fail("Base58Check"); else { p.Ok("Base58Check", 2); if (lab) p.Ok("wallet context"); } break;
            case PiiKind.EthereumAddress:
                if (hit.ChecksumValid) p.Ok("EIP-55 mixed-case checksum", 2);
                if (lab) p.Ok("wallet context");
                break;
            case PiiKind.SolanaAddress: if (hit.ChecksumValid) p.Ok("on-curve ed25519 key"); if (lab) p.Ok("wallet context"); break;
            case PiiKind.MoneroAddress: p.Ok("prefix + exact length"); if (lab) p.Ok("wallet context"); break;
            case PiiKind.SeedPhrase:
                if (!hit.ChecksumValid) { p.Fail("BIP-39 checksum"); break; }
                var words = Regex.Match(v, @"\(([0-9]+) words") is { Success: true } wm ? int.Parse(wm.Groups[1].Value, CultureInfo.InvariantCulture) : v.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length;
                var strong = !hit.PartialRun && words >= 18;   // a 12/15-word checksum passes by chance 1 in 16/32; 18+ words 1 in 64 or less
                p.Ok(strong ? "BIP-39 checksum, long phrase" : hit.PartialRun ? "BIP-39 checksum (chance-valid window)" : "BIP-39 checksum (12-15 words, 1-in-16+ by chance)", strong ? 2 : 1);
                if (lab) p.Ok("wallet context");
                break;
            case PiiKind.OnionAddress:
                if (v.Length == 62 && v.EndsWith(".onion", StringComparison.OrdinalIgnoreCase)) { if (OnionV3Valid(v)) p.Ok("v3 checksum", 2); else p.Fail("v3 checksum"); }
                else p.Ok("v2 shape (retired)");
                if (lab) p.Ok("label word");
                break;
            case PiiKind.SocialHandle or PiiKind.TelegramHandle: p.Ok("platform URL form"); if (lab) p.Ok("label word"); break;
            case PiiKind.IpAddress: Ip(v, lab, p); break;
            case PiiKind.MacAddress:
                p.Ok("valid MAC");
                if (Convert.ToInt32(v[..2], 16) is var b0 && (b0 & 3) == 0) p.Ok("unicast, vendor-assigned"); else p.Fail("multicast or locally administered");
                if (lab) p.Ok("label word");
                break;
            case PiiKind.GpsCoordinates:
                if (Regex.Matches(v, @"-?[0-9]+\.[0-9]+").Select(m => m.Value).ToList() is { Count: >= 2 } n && n.All(x => x.Split('.')[1].Length >= 4))
                {
                    var lat = double.Parse(n[0], CultureInfo.InvariantCulture); var lon = double.Parse(n[1], CultureInfo.InvariantCulture);
                    if (Math.Abs(lat) > 90 || Math.Abs(lon) > 180 || (lat == 0 && lon == 0)) p.Fail("coordinate range"); else p.Ok("lat/lon in range, 4+ decimals", 2);
                }
                else p.Fail("coordinate precision");
                if (lab) p.Ok("label word");
                break;
            case PiiKind.Imei:
                if (!hit.ChecksumValid) { p.Fail("Luhn"); break; }
                p.Ok("Luhn"); if (Regex.IsMatch(Digits(v), @"^(?:0\d|10|30|33|35|44|45|49|5[0-4]|86|91|98|99)")) p.Ok("TAC body prefix"); if (lab) p.Ok("label word");
                break;
            case PiiKind.SimIccid: if (!hit.ChecksumValid) p.Fail("Luhn"); else { p.Ok("Luhn"); if (lab) p.Ok("label word"); } break;
            case PiiKind.Ifsc or PiiKind.SwiftBic: p.Ok("bank code structure"); if (lab) p.Ok("label word"); break;
            case PiiKind.Jwt: Jwt(v, lab, p); break;
            default: Secret(hit, v, text, win, lab, path, fieldName, p); break;
        }
        return Finish(sens, p, userFile, CapOf(hit.Kind), outsideHome);
    }

    /// <summary>Why a hit is machinery rather than a person's data (a decimal's fraction digits, a URL id, an unlabelled counter, a coordinate-shaped slice of a number list); null when it may be real. Drives the weak rating and the noise stamp.</summary>
    internal static string? NoiseReason(PiiHit hit, string text)
    {
        var o = hit.Offset; var v = hit.MatchedValue;
        if (o < 0 || o > text.Length) return null;
        switch (hit.Kind)
        {
            case PiiKind.CreditCard:
                if (o >= 2 && text[o - 1] == '.' && char.IsAsciiDigit(text[o - 2])) return "digits are the fractional part of a decimal number";
                if (o >= 1 && text[o - 1] is '/' or '=' && !v.Any(c => c is ' ' or '-') && !Labelled(hit.Kind, Window(text, o, v.Length))) return "digits are an identifier inside a URL or query string";
                return null;
            case PiiKind.Imei:
                if (v.Contains("imei", StringComparison.OrdinalIgnoreCase) || Labelled(hit.Kind, Window(text, o, v.Length))) return null;
                return Regex.IsMatch(Digits(v), @"^(?:0\d|10|30|33|35|44|45|49|5[0-4]|86|91|98|99)") ? null : "15-digit number with no IMEI label and no valid device-type prefix";
            case PiiKind.GpsCoordinates:
                if (Regex.Matches(v, @"-?[0-9]+\.[0-9]+").Select(m => double.Parse(m.Value, CultureInfo.InvariantCulture)).ToList() is { Count: >= 2 } n && Math.Abs(n[0]) < 1 && Math.Abs(n[1]) < 1) return "pair of values near zero, not a position";
                var end = o + v.Length;
                if (Regex.IsMatch(text[end..Math.Min(text.Length, end + 4)], @"^\s*,\s*-?\d") || Regex.IsMatch(text[Math.Max(0, o - 4)..o], @"\d\s*,\s*$")) return "pair is part of a longer list of numbers";
                return null;
            default: return null;
        }
    }

    private static string Digits(string v) => new(v.Where(char.IsAsciiDigit).ToArray());
    private static bool IsRepeated(string d) => d.Length >= 6 && d.Distinct().Count() <= 2;
    private static bool IsSequential(string d)
    {
        if (d.Length < 6) return false;
        var up = true; var down = true;
        for (var i = 1; i < d.Length; i++) { var x = d[i] - d[i - 1]; if (x != 1 && x != -9) up = false; if (x != -1 && x != 9) down = false; }
        return up || down;
    }
    private static bool HasExpiry(string w) => Regex.IsMatch(w, @"\b(?:0[1-9]|1[0-2])\s?/\s?(?:\d{2}|20\d{2})\b");

    // ---- phone ---------------------------------------------------------------------------------

    // ponytail: ITU calling-code set is hand-listed; refresh from the ITU E.164 list if a country is missed.
    private static readonly HashSet<string> CallingCodes = new(
        ("1 7 20 27 30 31 32 33 34 36 39 40 41 43 44 45 46 47 48 49 51 52 53 54 55 56 57 58 60 61 62 63 64 65 66 81 82 84 86 90 91 92 93 94 95 98 " +
         "211 212 213 216 218 220 221 222 223 224 225 226 227 228 229 230 231 232 233 234 235 236 237 238 239 240 241 242 243 244 245 246 247 248 249 250 251 252 253 254 255 256 257 258 260 261 262 263 264 265 266 267 268 269 290 291 297 298 299 " +
         "350 351 352 353 354 355 356 357 358 359 370 371 372 373 374 375 376 377 378 379 380 381 382 383 385 386 387 389 420 421 423 500 501 502 503 504 505 506 507 508 509 590 591 592 593 594 595 596 597 598 599 " +
         "670 672 673 674 675 676 677 678 679 680 681 682 683 685 686 687 688 689 690 691 692 850 852 853 855 856 880 886 960 961 962 963 964 965 966 967 968 970 971 972 973 974 975 976 977 992 993 994 995 996 998").Split(' '));

    private static void Phone(string v, string win, string? field, bool label, Pts p)
    {
        var d = Digits(v); var intl = v.StartsWith('+');
        if (IsRepeated(d)) { p.Fail("repeated digits"); return; }
        if (IsSequential(d)) { p.Fail("sequential digits"); return; }
        if (Regex.IsMatch(v, @"^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}$|^\d{1,2}[-/.]\d{1,2}[-/.]\d{4}$|^(?:19|20)\d{6}$")) { p.Fail("date shape"); return; }
        if (Regex.IsMatch(v, @"^\d{1,5}(?:\.\d{1,5}){2,}$")) { p.Fail("version shape"); return; }
        string? cc = null; string nsn;
        if (intl)
        {
            cc = new[] { 1, 2, 3 }.Select(n => d.Length > n ? d[..n] : "").FirstOrDefault(c => c.Length > 0 && CallingCodes.Contains(c));
            if (cc is null) { p.Fail("country code"); return; }
            nsn = d[cc.Length..];
        }
        else if (d.Length == 11 && d[0] == '1') { cc = "1"; nsn = d[1..]; }
        else if (d.Length == 11 && d[0] == '0') { nsn = d[1..]; }
        else if (d.Length == 10)
        {
            var g = Regex.Matches(v, @"\d+").Select(m => m.Length).ToArray();
            if (d[0] is >= '6' and <= '9' && (g.Length == 1 || g.SequenceEqual(new[] { 5, 5 }))) cc = "91";   // bare or 5-5: the Indian mobile forms
            else if (g.SequenceEqual(new[] { 3, 3, 4 }) || g.Length == 1) cc = "1";                           // 3-3-4 or (3) 3-4: NANP, judged strictly below
            nsn = d;
        }
        else nsn = d;
        var lenOk = cc switch { "1" or "91" => nsn.Length == 10, "44" => nsn.Length is 9 or 10, _ => nsn.Length is >= 6 and <= 12 };
        if (!lenOk) { p.Fail("length for country"); return; }
        var plan = cc switch
        {
            "1" => Regex.IsMatch(nsn, @"^[2-9]\d\d[2-9]\d\d\d{4}$") && nsn.Substring(1, 2) != "11" && !(nsn.Substring(3, 3) == "555" && nsn[6] == '0' && nsn[7] == '1'),
            "91" => nsn[0] != '0',
            "44" => "123578".Contains(nsn[0]) || nsn[0] == '9',
            _ => nsn[0] != '0',
        };
        if (!plan) { p.Fail("number-plan range"); return; }
        if (intl) p.Ok($"country code +{cc}, length and number plan", 2); else p.Ok($"length and number plan{(cc is null ? "" : " (+" + cc + ")")}");
        if (label || (field is not null && Regex.IsMatch(field, "phone|mobile|tel|contact|cell", RegexOptions.IgnoreCase))) p.Ok("context");
    }

    // ---- email ---------------------------------------------------------------------------------

    // ponytail: embedded TLD subset (all ccTLDs + common gTLDs); replace with the IANA list if a real one is missed.
    private static readonly HashSet<string> Tlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "com","net","org","edu","gov","mil","int","info","biz","name","pro","mobi","asia","tel","travel","jobs","museum","aero","coop","cat","app","dev","io","ai","co","me","tv","ly","sh","cloud","online","site","tech","store","shop","blog","xyz","top","club","live","news","email","agency","solutions","services","group","company","network","digital","world","today","space","website","link","page","media","global","systems","zone","life","love","studio","design","work","press","bank","money","finance","capital","fund","trade","market","crypto","wallet","chat","social","team","tools","press","law","legal","health","care","fit","guru","ninja","rocks","academy","center","city","community","consulting","education","expert","foundation","institute","partners","report","school","university","vision",
        "ac","ad","ae","af","ag","al","am","ao","aq","ar","as","at","au","aw","ax","az","ba","bb","bd","be","bf","bg","bh","bi","bj","bm","bn","bo","br","bs","bt","bw","by","bz","ca","cd","cf","cg","ch","ci","ck","cl","cm","cn","cr","cu","cv","cw","cx","cy","cz","de","dj","dk","dm","do","dz","ec","ee","eg","er","es","et","eu","fi","fj","fk","fm","fo","fr","ga","gd","ge","gf","gg","gh","gi","gl","gm","gn","gp","gq","gr","gt","gu","gw","gy","hk","hn","hr","ht","hu","id","ie","il","im","in","iq","ir","is","it","je","jm","jo","jp","ke","kg","kh","ki","km","kn","kp","kr","kw","ky","kz","la","lb","lc","li","lk","lr","ls","lt","lu","lv","ma","mc","md","mg","mh","mk","ml","mm","mn","mo","mp","mq","mr","ms","mt","mu","mv","mw","mx","my","mz","na","nc","ne","nf","ng","ni","nl","no","np","nr","nu","nz","om","pa","pe","pf","pg","ph","pk","pl","pm","pn","pr","ps","pt","pw","py","qa","re","ro","rs","ru","rw","sa","sb","sc","sd","se","sg","si","sk","sl","sm","sn","so","sr","ss","st","su","sv","sx","sy","sz","tc","td","tg","th","tj","tk","tl","tm","tn","to","tr","tt","tw","tz","ua","ug","uk","us","uy","uz","va","vc","ve","vg","vi","vn","vu","wf","ws","ye","yt","za","zm","zw",
    };

    private static readonly HashSet<string> ConsumerMail = new(StringComparer.OrdinalIgnoreCase)
    {
        "gmail.com","googlemail.com","outlook.com","hotmail.com","live.com","msn.com","yahoo.com","yahoo.in","yahoo.co.in","yahoo.co.uk","ymail.com","icloud.com","me.com","mac.com","proton.me","protonmail.com","pm.me","aol.com","rediffmail.com","zoho.com","gmx.com","gmx.net","mail.com","yandex.com","yandex.ru","fastmail.com","tutanota.com","tuta.io","hey.com","qq.com","163.com","naver.com",
    };

    private static readonly HashSet<string> PlaceholderDomainLabels = new(StringComparer.OrdinalIgnoreCase) { "example", "test", "invalid", "localhost", "local", "domain", "yourdomain", "mydomain", "yoursite", "yourcompany", "sample", "foo", "bar", "placeholder" };
    private static readonly HashSet<string> PlaceholderLocals = new(StringComparer.OrdinalIgnoreCase) { "user", "username", "name", "yourname", "your.name", "you", "someone", "somebody", "email", "youremail", "your.email", "test", "testing", "foo", "bar", "john.doe", "jane.doe", "johndoe", "janedoe", "first.last", "firstname.lastname", "abc", "xyz", "sample", "example", "me", "mail" };
    private static readonly string[] VendorLocalPrefixes = { "noreply", "no-reply", "no_reply", "donotreply", "do-not-reply", "notification", "notifications", "bounce", "bounces", "mailer", "newsletter", "postmaster", "abuse" };
    private static readonly string[] VendorDomainParts = { "users.noreply.github.com", "reply.github.com", "amazonses.com", "sentry.io", "sentry-next.wixpress.com", "mailgun.org", "sendgrid.net", "bounce." };

    internal static string? EmailVeto(string email)
    {
        var at = email.LastIndexOf('@');
        if (at <= 0 || at == email.Length - 1) return "syntax";
        var local = email[..at]; var domain = email[(at + 1)..].ToLowerInvariant();
        if (local.Length > 64 || local[0] == '.' || local[^1] == '.' || local.Contains("..", StringComparison.Ordinal)) return "syntax";
        var labels = domain.Split('.');
        if (labels.Length < 2 || labels.Any(l => l.Length is 0 or > 63 || l[0] == '-' || l[^1] == '-')) return "syntax";
        if (!Tlds.Contains(labels[^1])) return "real TLD";
        if (labels.Any(PlaceholderDomainLabels.Contains) || PlaceholderLocals.Contains(local) || Regex.IsMatch(local, @"x{3,}|\*{2,}", RegexOptions.IgnoreCase)) return "placeholder, masked or example address";
        if (VendorLocalPrefixes.Any(x => local.StartsWith(x, StringComparison.OrdinalIgnoreCase)) || VendorDomainParts.Any(x => domain.Contains(x, StringComparison.Ordinal))) return "vendor or package address";
        if (Regex.IsMatch(local, @"^[0-9a-f]{20,}$", RegexOptions.IgnoreCase) || Regex.IsMatch(local, @"\d{9,}")) return "machine-generated local part";
        return null;
    }

    private static void Email(string v, bool label, Pts p)
    {
        if (EmailVeto(v) is { } why) { p.Fail(why); return; }
        p.Ok("syntax + real TLD");
        if (ConsumerMail.Contains(v[(v.LastIndexOf('@') + 1)..])) p.Ok("consumer mailbox provider");
        if (label) p.Ok("label word");
    }

    // ---- IP ------------------------------------------------------------------------------------

    private static void Ip(string v, bool label, Pts p)
    {
        if (!System.Net.IPAddress.TryParse(v, out var ip)) { p.Fail("syntax"); return; }
        var b = ip.GetAddressBytes(); var routable = true;
        if (b.Length == 4)
            routable = !(b[0] is 0 or 10 or 127 or >= 224 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)
                         || (b[0] == 192 && b[1] == 0 && b[2] == 2) || (b[0] == 198 && b[1] == 51 && b[2] == 100) || (b[0] == 203 && b[1] == 0 && b[2] == 113) || (b[0] == 100 && b[1] is >= 64 and <= 127));
        else
            routable = !(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || System.Net.IPAddress.IsLoopback(ip) || (b[0] & 0xFE) == 0xFC || (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) || ip.Equals(System.Net.IPAddress.IPv6None) || ip.Equals(System.Net.IPAddress.IPv6Any));
        if (!routable) { p.Fail("routable public address"); return; }
        p.Ok("valid routable address"); if (label) p.Ok("label word");
    }

    // ---- secrets -------------------------------------------------------------------------------

    private static readonly string[] PlaceholderTokens = { "example", "sample", "placeholder", "changeme", "change_me", "change-me", "your_", "your-", "yourkey", "yourtoken", "dummy", "fake", "redacted", "insert", "replace", "todo", "xxxx", "****", "....", "<", ">", "${", "{{", "%(", "$(", "process.env", "os.environ", "getenv", "secret_here", "token_here", "key_here", "null", "none", "undefined", "password", "12345" };

    internal static bool IsPlaceholder(string value)
    {
        var s = value.Trim('"', '\'', ' ');
        if (s.Length < 4 || s.Distinct().Count() <= 3) return true;
        foreach (var t in PlaceholderTokens) if (s.Contains(t, StringComparison.OrdinalIgnoreCase)) return true;
        return s.StartsWith('$') || s.EndsWith("()", StringComparison.Ordinal);
    }

    internal static double Entropy(string s)
    {
        if (s.Length == 0) return 0;
        var h = 0.0;
        foreach (var g in s.GroupBy(c => c)) { var f = (double)g.Count() / s.Length; h -= f * Math.Log2(f); }
        return h;
    }

    /// <summary>Random-looking: long enough, varied, high entropy, and not built from plain lowercase words.</summary>
    internal static bool LooksRandom(string body)
    {
        if (body.Length < 16 || body.Distinct().Count() < 10 || Entropy(body) < 3.3) return false;
        return body.Split('-', '_').Count(t => t.Length >= 4 && t.All(char.IsAsciiLetterLower)) < 2;   // two or more plain lowercase words: a file name or slug, not a key
    }

    private static readonly string[] CredentialFileHints = { ".env", ".ini", ".conf", ".cfg", ".yml", ".yaml", ".properties", ".toml", ".npmrc", ".netrc", ".pgpass", "credentials", "secrets", "wp-config", "settings", "config", ".aws", ".ssh", "id_rsa", "id_ed25519", ".pem", ".key", ".p12" };
    private static bool CredentialFile(string? path) => path is not null && CredentialFileHints.Any(h => path.Contains(h, StringComparison.OrdinalIgnoreCase));

    private static void Secret(PiiHit hit, string v, string text, string win, bool lab, string? path, string? field, Pts p)
    {
        var ctx = lab || CredentialFile(path);
        switch (hit.Kind)
        {
            case PiiKind.PrivateKeyBlock:
            {
                p.Ok("PEM header");
                var end = Math.Min(text.Length, hit.Offset + v.Length + 6000);
                var tail = hit.Offset >= 0 && hit.Offset + v.Length <= text.Length ? text[(hit.Offset + v.Length)..end] : "";
                var endMark = tail.IndexOf("-----END", StringComparison.Ordinal);
                var body = endMark >= 0 ? tail[..endMark] : tail;
                if (endMark >= 0 && Regex.Matches(body, @"[A-Za-z0-9+/=]").Count >= 64) p.Ok("full key body present");
                if (ctx) p.Ok("key-store context");
                return;
            }
            case PiiKind.CloudAccessKey:
                if (IsPlaceholder(v[4..]) || v.EndsWith("EXAMPLE", StringComparison.Ordinal)) { p.Fail("placeholder or documented example key"); return; }
                p.Ok("AKIA/ASIA prefix + 20 chars"); if (Entropy(v[4..]) < 3.0) { p.Fail("entropy"); return; } p.Ok("entropy");
                if (ctx || Regex.IsMatch(win, @"\b[A-Za-z0-9/+=]{40}\b")) p.Ok("secret key or AWS context");
                return;
            case PiiKind.ApiKeySecret:
            {
                var m = Regex.Match(v, @"^(?:api[_-]?key|api[_-]?secret|secret[_-]?access[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?token)\s*[:=]\s*[""']?(.+)$", RegexOptions.IgnoreCase);
                var body = m.Success ? m.Groups[1].Value : v;
                if (IsPlaceholder(body)) { p.Fail("placeholder or test value"); return; }
                p.Ok(m.Success ? "labelled assignment" : "known issuer prefix");
                if (!LooksRandom(m.Success ? body : v[(v.IndexOfAny(new[] { '_', '-' }) + 1)..])) { p.Fail("entropy (prose-like or low-variety)"); return; }
                p.Ok("random-looking value (entropy)");
                if (ctx) p.Ok("credential context");
                return;
            }
            case PiiKind.DatabaseCredential:
            {
                var m = Regex.Match(v, @"://[^:@/]+:([^@/]+)@([^/\s]+)");
                var pw = m.Success ? m.Groups[1].Value : ""; var host = m.Success ? m.Groups[2].Value : "";
                if (pw.Length < 6 || IsPlaceholder(pw) || Regex.IsMatch(pw, @"^(?:pass|root|admin|postgres|secret|passwd|mysql)$", RegexOptions.IgnoreCase)) { p.Fail("placeholder or default password"); return; }
                p.Ok("inline password in connection URL"); p.Ok("non-placeholder password");
                if (!Regex.IsMatch(host, @"^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|host|db)(?::|$)", RegexOptions.IgnoreCase)) p.Ok("real host");
                return;
            }
            case PiiKind.PaymentGatewayKey:
                if (v.StartsWith("pk_", StringComparison.Ordinal) || v.StartsWith("rzp_", StringComparison.Ordinal)) { p.Fail("secret-key (publishable or key-id values are public by design)"); return; }
                p.Ok("issuer prefix + length");
                if (!v.Contains("_test_", StringComparison.Ordinal) && LooksRandom(v[(v.LastIndexOf('_') + 1)..])) p.Ok("live-mode random key");
                else if (v.Contains("_test_", StringComparison.Ordinal)) p.Passed.Add("test-mode key (sandbox)");
                if (ctx && p.N >= 2) p.Ok("payment context");
                return;
            default: p.Ok("matched"); if (ctx) p.Ok("context"); return;
        }
    }

    private static void Jwt(string v, bool lab, Pts p)
    {
        try
        {
            var parts = v.Split('.');
            string J(string s) { s = s.Replace('-', '+').Replace('_', '/'); s = s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='); return Encoding.UTF8.GetString(Convert.FromBase64String(s)); }
            var h = J(parts[0]); var pl = J(parts[1]);
            if (!h.Contains("\"alg\"", StringComparison.Ordinal) || !pl.TrimStart().StartsWith('{')) { p.Fail("header/payload JSON"); return; }
            if (pl.Contains("John Doe", StringComparison.Ordinal) || pl.Contains("1234567890", StringComparison.Ordinal)) { p.Fail("documented sample token"); return; }
            p.Ok("header and payload decode as JSON"); if (pl.Contains("\"exp\"", StringComparison.Ordinal) || pl.Contains("\"iss\"", StringComparison.Ordinal)) p.Ok("claims present");
            if (lab) p.Ok("auth context");
        }
        catch (Exception ex) when (ex is FormatException or IndexOutOfRangeException or ArgumentException) { p.Fail("base64url decode"); }
    }

    private static bool OnionV3Valid(string onion)
    {
        try
        {
            if (!SHA3_256.IsSupported) return true;   // ponytail: no SHA3 on this platform, fall back to shape only
            var b32 = onion[..56].ToUpperInvariant(); var bytes = new byte[35]; int bits = 0, acc = 0, n = 0;
            foreach (var c in b32) { var x = c <= 'Z' ? c - 'A' : c - '2' + 26; acc = (acc << 5) | x; bits += 5; if (bits >= 8) { bits -= 8; bytes[n++] = (byte)((acc >> bits) & 0xFF); } }
            var pub = bytes[..32]; var input = Encoding.ASCII.GetBytes(".onion checksum").Concat(pub).Concat(new byte[] { 3 }).ToArray();
            var h = SHA3_256.HashData(input);
            return bytes[34] == 3 && bytes[32] == h[0] && bytes[33] == h[1];
        }
        catch (Exception ex) when (ex is IndexOutOfRangeException or ArgumentException) { return false; }
    }

    // ---- operator-list hits (keyword and regex) -------------------------------------------------

    private static readonly Regex CredentialKv = new(@"^(?<k>[A-Za-z0-9_.\-]*(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key)[A-Za-z0-9_.\-]*)\s*[:=]\s*(?<v>.+)$", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    private static readonly Regex LabelBefore = new(@"(?:no\.?|number|#|id|reg(?:istration)?|licen[cs]e|plate|handle|profile|username|user|follow|account)\W{0,3}$", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    /// <summary>Rate a keyword or regex list hit. The list's own severity is the sensitivity ceiling; confidence steps it down, and 3+ distinct co-occurring terms in a user file step a keyword list up one tier.</summary>
    internal static HitRating RateList(bool regex, Severity listSev, bool wholeWord, string matched, string text, int offset, string? path, bool userFile, int coTerms, bool outsideHome = false)
    {
        if (listSev == Severity.Low) return new(Severity.Low, HitConf.Plausible, "plausible: operator list match", "operator list · low");
        var p = new Pts();
        var credential = regex && CredentialKv.Match(matched) is { Success: true } kv ? kv : null;
        var inUrlQuery = credential is not null && offset > 0 && offset <= text.Length && text[offset - 1] is '?' or '&';   // a link parameter, not a stored credential
        if (credential is not null)
        {
            var val = credential.Groups["v"].Value.Trim().Trim('"', '\'', ',', ';');
            if (inUrlQuery) p.Fail("URL query parameter (a link, not a stored credential)");
            else if (IsPlaceholder(val) || val.Length < 6 || val.Contains(' ') && val.Split(' ').Length > 2) p.Fail("placeholder, code reference or prose value");
            else
            {
                p.Ok("key=value credential assignment");
                var classes = new[] { val.Any(char.IsUpper), val.Any(char.IsLower), val.Any(char.IsDigit), val.Any(c => !char.IsLetterOrDigit(c)) }.Count(x => x);
                if (LooksRandom(val) || classes >= 2 || val.Length >= 12) p.Ok("password-like value (mixed classes, length or entropy)");
                if (CredentialFile(path) || Regex.IsMatch(Window(text, offset, matched.Length), @"(?m)^\s*" + Regex.Escape(credential.Groups["k"].Value))) p.Ok("config or key=value line context");
            }
            var conf = p.Veto ? HitConf.Weak : (HitConf)Math.Min(3, p.N);
            var sev = (Severity)Math.Min((int)Tier(HitSens.Secret, conf, userFile), (int)listSev);
            return new(sev, conf, p.Veto ? $"weak: failed {p.Failed}" : $"{conf.ToString().ToLowerInvariant()}: {string.Join(" + ", p.Passed)}", $"secret · {(p.Veto ? "failed check" : conf.ToString().ToLowerInvariant())} · {Where(userFile, outsideHome)}");
        }
        if (regex) { p.Ok("operator pattern matched"); if (LabelBefore.IsMatch(text[Math.Max(0, offset - 40)..Math.Min(text.Length, Math.Max(0, offset))])) p.Ok("label before the value"); }
        else { p.Ok(wholeWord ? "whole-word term match" : "substring term match", wholeWord ? 2 : 1); if (coTerms >= 3) p.Ok($"{coTerms} distinct list terms in the same file"); }
        var c = (HitConf)Math.Min(3, p.N);
        var s = listSev;
        if (c == HitConf.Confirmed && !regex && userFile) s = (Severity)Math.Min((int)Severity.High, (int)s + 1);
        else s = (Severity)Math.Max(0, (int)s - Math.Max(0, 2 - (int)c));
        if (!userFile && s > Severity.Low) s--;
        return new(s, c, $"{c.ToString().ToLowerInvariant()}: {string.Join(" + ", p.Passed)}", $"operator list · {c.ToString().ToLowerInvariant()} · {Where(userFile, outsideHome)}");
    }

    // ---- case-linked and structural analyzer findings: severity is already evidence-tiered, this records why ----

    /// <summary>Add <c>confidence</c> and <c>severity_basis</c> to an analyzer finding that lacks them; severity is never changed here.</summary>
    internal static Fact Stamp(Fact f)
    {
        if (!f.ModuleId.StartsWith("analyzers.", StringComparison.Ordinal) || f.ModuleId == CorrelationTable.ModuleId || f.Fields.ContainsKey("confidence")) return f;
        string? V(string k) => f.Fields.TryGetValue(k, out var x) && !string.IsNullOrEmpty(x) ? x : null;
        var (conf, basis) = f.SubArtifact switch
        {
            "Hash Match" => V("sha256") is not null ? ("confirmed: exact SHA-256 match to an operator hash set", "case-linked · exact hash match") : ("validated: exact MD5 match to an operator hash set (MD5 can collide)", "case-linked · exact hash match"),
            "Hash Match (Conflict)" => ("plausible: the same file is on a known-bad and a known-good set", "case-linked · set conflict"),
            "Crypto Address Watchlist Hit" => ("confirmed: exact address on an operator watchlist + checksum", "case-linked · exact watchlist match"),
            "YARA Hit" => ("validated: operator YARA rule matched the file content", "case-linked · rule match"),
            "Known-Bad Process Image" => V("currently_running") == "true" ? ("confirmed: exact image match to an operator set + process running now", "case-linked · running known-bad image") : ("validated: exact image match to an operator set, not running", "case-linked · known-bad image at rest"),
            "C2 Endpoint Match" => f.Severity == Severity.CriticalIoc ? ("confirmed: ESTABLISHED socket to an operator-listed endpoint", "live indicator · established") : ("validated: connection attempt to an operator-listed endpoint, far end not proven", "live indicator · attempt only"),
            "Active Full-Disk Encryption" or "On-Disk FDE Signature" or "Running Encryptor Process" => ("confirmed: OS status or on-disk signature read directly", "full-disk encryption evidence"),
            "EFS Encrypted File" or "Encrypted Archive" => ("confirmed: encryption flag or header read from the file", "structural evidence"),
            var e when e.StartsWith("Encrypted Container (corroborated", StringComparison.Ordinal) => ("validated: container signature + the container tool's own history", "corroborated container"),
            var e when e.StartsWith("Potential Encrypted Container", StringComparison.Ordinal) => ("plausible: entropy heuristic only, not confirmable", "heuristic · capped at Medium"),
            _ => (null, null),
        };
        if (conf is null) return f;
        var fields = new Dictionary<string, string?>(f.Fields) { ["confidence"] = conf };
        fields.TryAdd("severity_basis", basis);
        return f with { Fields = fields };
    }
}
