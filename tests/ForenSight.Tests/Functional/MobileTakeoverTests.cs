using ForenSight.Modules.Mobile.Android;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Takeover access comes from enabled-service settings and the active-admin list, not from BIND_* permissions (synthetic output).</summary>
public class MobileTakeoverTests
{
    [Fact]
    public void Enabled_service_settings_name_their_packages()
    {
        Assert.Equal(new[] { "com.evil.kyc", "com.good.reader" }, AndroidApps.ServicePackages("com.evil.kyc/com.evil.kyc.Svc:com.good.reader/.Reader").OrderBy(x => x));
        Assert.Empty(AndroidApps.ServicePackages("null"));
        Assert.Empty(AndroidApps.ServicePackages(null));
        Assert.Empty(AndroidApps.ServicePackages("bad pkg/x;rm -rf"));
    }

    [Fact]
    public void Active_admins_are_read_from_the_enabled_admins_block_only()
    {
        const string dump = "Device Policy Manager state:\n  Device Owner:\n    package=com.not.admin\n  Enabled Device Admins (User 0, provisioningState: 0):\n    com.evil.kyc/com.evil.kyc.Admin:\n      uid=10123\n    ComponentInfo{com.corp.dpc/com.corp.dpc.Rx}:\n  Other:\n    com.later/x.Y:\n";
        Assert.Equal(new[] { "com.corp.dpc", "com.evil.kyc" }, AdbSystemCollectors.ParseActiveAdmins(dump).OrderBy(x => x));
        Assert.Empty(AdbSystemCollectors.ParseActiveAdmins(null));
    }

    [Fact]
    public void An_enabled_service_adds_the_access_and_the_risk_to_the_app_row()
    {
        var row = new Dictionary<string, string?> { ["package"] = "com.evil.kyc", ["granted_permissions"] = "read SMS", ["risk_indicator"] = "Sideloaded + can read SMS" };
        var none = new HashSet<string>();
        var r = AndroidApps.WithTakeover(row, new HashSet<string> { "com.evil.kyc" }, none, new HashSet<string> { "com.evil.kyc" });
        Assert.Equal("read SMS; accessibility; device admin", r["granted_permissions"]);
        Assert.Equal("Sideloaded + can read SMS, accessibility control", r["risk_indicator"]);
        Assert.Same(row, AndroidApps.WithTakeover(row, none, none, new HashSet<string> { "other" }));
    }

    [Fact]
    public void Accessibility_service_makes_a_sideloaded_app_a_takeover_candidate_in_the_correlation()
    {
        var app = CorrelationKit.Mod("mobile.android", "Installed Applications", ("package", "com.evil.kyc"), ("application", "KYC"), ("installed_on", "2026-10-10T09:00:00Z"), ("install_type", "user"),
            ("installer", "ADB / sideloaded (no installer recorded)"), ("risk_indicator", "Sideloaded + accessibility control"), ("granted_permissions", "accessibility"));
        Assert.Single(CorrelationKit.Findings(CorrelationKit.Run(new[] { app }), "COR-PH2-01"));
    }
}
