using System.Net.Http;
using System.Net.NetworkInformation;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Shared "attempt-if-online-else-skip" external-IP lookup (docs/decisions/os-artifacts-metrics.md
/// §5 locked decision #2). Originally lived only inside <c>MacOsMetricsCollector</c>; extracted here
/// so the Live/IoC collector (docs/decisions/live-ioc.md §0.2 row 3) reuses the SAME egress
/// mechanism/footprint wording instead of a second implementation (Ponytail: reuse before
/// rewriting). Never blocks a scan — offline or a failed request both degrade to zero facts.
/// </summary>
internal static class ExternalIpProbe
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(4);

    /// <summary>
    /// Attempts one HTTPS GET to a public IP-echo endpoint. Returns null (footprint-disclosed) when
    /// offline or the request fails; never throws.
    /// </summary>
    public static async Task<string?> TryGetAsync(string moduleId, string subArtifact, CollectionContext context, CancellationToken ct)
    {
        // net-1: opt-IN, not opt-out. This is the ONLY outbound request the tool makes, and on a
        // seized machine it is an unauthorised connection the operator cannot un-send — it lands in
        // the suspect's own network logs and blows a covert job. Offline-first (CLAUDE.md §3) means
        // the default pass emits nothing. Gated here, in the one shared probe, so all three OS
        // collectors are covered by a single guard.
        if (!context.ExternalIpOptIn)
        {
            context.Footprint.Record(FootprintKind.Network, moduleId,
                $"The external IP lookup was not run. It is opt-in (--external-ip) and was " +
                "not enabled for this run. No outbound request was made and no packet left this host. " +
                "The absence of an external IP in this report is a deliberate choice, not a finding " +
                "that the target has no internet connectivity.");
            return null;
        }

        if (!NetworkInterface.GetIsNetworkAvailable())
        {
            context.Footprint.Record(FootprintKind.Network, moduleId,
                $"The external IP lookup was skipped because no network interface is available (offline-first).");
            return null;
        }

        using var http = new HttpClient { Timeout = DefaultTimeout };
        try
        {
            var ip = await http.GetStringAsync("https://api.ipify.org", ct);
            context.Footprint.Record(FootprintKind.Network, moduleId,
                $"The external IP lookup fetched the public address. The request to https://api.ipify.org succeeded.");
            return ip.Trim();
        }
        catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested)
        {
            context.Footprint.Record(FootprintKind.Network, moduleId,
                $"The external IP lookup failed. The request was attempted ({ex.GetType().Name}: {ex.Message}).");
            return null;
        }
    }
}
