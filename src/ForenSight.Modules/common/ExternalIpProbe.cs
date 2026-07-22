using System.Net.Http;
using System.Net.NetworkInformation;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Shared "attempt-if-online-else-skip" external-IP lookup (docs/gateways/os-artifacts-metrics.md
/// §5 locked decision #2). Originally lived only inside <c>MacOsMetricsCollector</c>; extracted here
/// so the Live/IoC collector (docs/gateways/live-ioc.md §0.2 row 3) reuses the SAME egress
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
        if (!NetworkInterface.GetIsNetworkAvailable())
        {
            context.Footprint.Record(FootprintKind.Network, moduleId,
                $"{subArtifact}: skipped — no network interface available (offline-first).");
            return null;
        }

        using var http = new HttpClient { Timeout = DefaultTimeout };
        try
        {
            var ip = await http.GetStringAsync("https://api.ipify.org", ct);
            context.Footprint.Record(FootprintKind.Network, moduleId,
                $"{subArtifact}: GET https://api.ipify.org succeeded.");
            return ip.Trim();
        }
        catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested)
        {
            context.Footprint.Record(FootprintKind.Network, moduleId,
                $"{subArtifact}: attempted and failed — {ex.GetType().Name}: {ex.Message}");
            return null;
        }
    }
}
