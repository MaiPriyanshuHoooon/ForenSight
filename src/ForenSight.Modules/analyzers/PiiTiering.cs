using System.Reflection;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>Public values (token contracts, genesis addresses, documented test cards) that are well-formed but evidence of nothing; embedded starter list plus optional sidecar files.</summary>
internal sealed class KnownPublicValues
{
    internal const string Subdir = "pii-known-public";
    private const string ResourceName = "ForenSight.Modules.Resources.pii-known-public.txt";
    private readonly HashSet<string> _values;
    private KnownPublicValues(HashSet<string> values) => _values = values;
    public int Count => _values.Count;

    public static readonly KnownPublicValues None = new(new HashSet<string>());

    /// <summary>0x addresses compare lower-case; card numbers compare digits-only; everything else exact.</summary>
    internal static string Normalize(string v)
    {
        v = v.Trim();
        if (v.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return v.ToLowerInvariant();
        return v.Length > 0 && v.All(c => char.IsDigit(c) || c is ' ' or '-') ? new string(v.Where(char.IsDigit).ToArray()) : v;
    }

    public bool Contains(string value) => _values.Contains(Normalize(value));

    public static KnownPublicValues Load(AnalysisContext context, string moduleId)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        void Add(IEnumerable<string> lines) { foreach (var raw in lines) { var l = raw.Trim(); if (l.Length > 0 && !l.StartsWith('#')) set.Add(Normalize(l)); } }
        try
        {
            using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName);
            if (stream is not null) { using var r = new StreamReader(stream); Add(r.ReadToEnd().Split('\n')); }
        }
        catch (IOException) { }
        foreach (var path in SidecarPaths.ListFiles(Path.Combine(context.SidecarBaseDirectory, Subdir)))
        {
            try
            {
                var before = set.Count;
                Add(File.ReadLines(path));
                SidecarPaths.DisclosureLoad(context, moduleId, "known-public PII values", path, set.Count - before);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId, $"Known-public PII values: '{path}' could not be read — {ex.GetType().Name}. Its values were NOT treated as public.");
            }
        }
        return new KnownPublicValues(set);
    }
}

/// <summary>The evidence ladder for PII and operator-list hits: Low = format only / not a user file / known public; Medium = checksum or label-backed in a user file, or an email/phone in a user file; High = a usable secret in a user file. Case-linked High (watchlist, hash set, YARA) is decided elsewhere.</summary>
internal static class PiiTiering
{
    private static readonly HashSet<PiiKind> WeakChecksum = new() { PiiKind.SolanaAddress, PiiKind.Imei, PiiKind.SimIccid };   // on-curve / Luhn alone proves nothing about ownership
    private static readonly HashSet<PiiKind> UsableSecrets = new() { PiiKind.PrivateKeyBlock, PiiKind.CloudAccessKey, PiiKind.ApiKeySecret, PiiKind.DatabaseCredential, PiiKind.PaymentGatewayKey };

    internal const string BasisPublic = "known public value", BasisNotUser = "not in a user file", BasisFormat = "format only";

    internal static (Severity Severity, string Basis) Decide(PiiHit hit, bool userFile, bool knownPublic, bool contextBacked)
    {
        if (knownPublic) return (Severity.Low, BasisPublic);
        var where = userFile ? "user document" : null;
        if (hit.Kind == PiiKind.PaymentGatewayKey && hit.MatchedValue.Contains("_test_", StringComparison.OrdinalIgnoreCase))
            return (Severity.Medium, "test key · " + (where ?? "not in a user file"));
        if (UsableSecrets.Contains(hit.Kind))
            return userFile ? (Severity.High, "usable secret · user document") : (Severity.Medium, "usable secret · not in a user file");
        if (hit.Kind == PiiKind.SeedPhrase)
        {
            if (!hit.ChecksumValid) return (Severity.Low, BasisFormat);
            var strong = !hit.PartialRun || contextBacked;
            if (userFile) return strong ? (Severity.High, "seed phrase checksum valid · user document") : (Severity.Medium, "seed phrase checksum valid, chance-valid window · user document");
            return strong ? (Severity.Medium, "seed phrase checksum valid · not in a user file") : (Severity.Low, BasisNotUser);
        }
        if (hit.Kind == PiiKind.Jwt) return userFile ? (Severity.Medium, "token shape · user document") : (Severity.Low, BasisNotUser);
        var backed = hit.Kind == PiiKind.IndianAadhaar ? hit.ChecksumValid : hit.ChecksumValid && !WeakChecksum.Contains(hit.Kind);   // Aadhaar: Verhoeff, with or without a label word
        if (hit.Kind is PiiKind.Email or PiiKind.Phone) return userFile ? (Severity.Medium, "contact detail · user document") : (Severity.Low, BasisFormat);   // no checksum exists; the user's own file is the evidence
        if (!backed) return (Severity.Low, BasisFormat);
        return userFile ? (Severity.Medium, (hit.Kind == PiiKind.IndianAadhaar && contextBacked ? "checksum valid + label word · " : "checksum valid · ") + "user document") : (Severity.Low, BasisNotUser);
    }

    /// <summary>An operator list's own severity, capped by where the hit sits: High only in a user file (else Medium); Medium only in a user file (else Low).</summary>
    internal static (Severity Severity, string Basis) ForList(Severity listSeverity, bool userFile) => (listSeverity, userFile) switch
    {
        (Severity.High, true) => (Severity.High, "operator list · user document"),
        (Severity.High, false) => (Severity.Medium, "operator list · not in a user file"),
        (Severity.Medium, true) => (Severity.Medium, "operator list · user document"),
        (Severity.Medium, false) => (Severity.Low, "operator list · not in a user file"),
        _ => (listSeverity, "operator list"),
    };
}
