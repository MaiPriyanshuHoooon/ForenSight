using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Mobile.Android;
using ForenSight.Modules.Mobile.Ios;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Device posture (root / jailbreak / device owner / configuration profiles) against synthetic data.
/// The Android parsers follow documented dumpsys output and are unverified on hardware.</summary>
public sealed class MobilePostureTests
{
    private static Dictionary<string, string> Props(params (string, string)[] kv) => kv.ToDictionary(x => x.Item1, x => x.Item2);

    [Fact]
    public void Root_indicators_come_from_props_and_packages_only()
    {
        var props = Props(("ro.debuggable", "1"), ("ro.secure", "0"), ("ro.build.tags", "release-keys,test-keys"), ("ro.boot.verifiedbootstate", "orange"));
        var text = AdbSystemCollectors.RootIndicators(props, new[] { "com.android.chrome", "com.topjohnwu.magisk", "me.weishu.kernelsu" })!;
        Assert.Contains("Magisk (com.topjohnwu.magisk)", text);
        Assert.Contains("KernelSU (me.weishu.kernelsu)", text);
        Assert.Contains("ro.debuggable=1", text);
        Assert.Contains("ro.secure=0", text);
        Assert.Contains("test-keys", text);
        Assert.Contains("bootloader unlocked", text);
        Assert.DoesNotContain("chrome", text);

        var clean = Props(("ro.debuggable", "0"), ("ro.secure", "1"), ("ro.boot.verifiedbootstate", "green"));
        Assert.Equal("No root indicators matched", AdbSystemCollectors.RootIndicators(clean, new[] { "com.android.chrome" }));
        Assert.Contains("app list was not collected", AdbSystemCollectors.RootIndicators(clean, null));
        Assert.Null(AdbSystemCollectors.RootIndicators(new Dictionary<string, string>(), new[] { "x" }));
    }

    private const string Policy = """
        Device Policy Manager state:
          Immutable state:
            mHasFeature=true
          Device Owner:
            admin=ComponentInfo{com.corp.dpc/com.corp.dpc.AdminReceiver}
            name=Corp MDM
            package=com.corp.dpc
            isOrganizationOwnedDevice=true
          Profile Owner (User 10):
            admin=ComponentInfo{com.work.agent/com.work.agent.Receiver}
            name=Work
          Device Owner Type: 0
          Enabled Device Admins (User 0, provisioningState: 3):
            ComponentInfo{com.corp.dpc/com.corp.dpc.AdminReceiver}:
        """;

    [Fact]
    public void Device_policy_names_the_device_owner_and_profile_owners()
    {
        var (device, profile) = AdbSystemCollectors.ParseDevicePolicy(Policy);
        Assert.Equal("com.corp.dpc [organisation-owned]", device);
        Assert.Equal("com.work.agent (User 10)", profile);

        var (d2, p2) = AdbSystemCollectors.ParseDevicePolicy("Device Policy Manager state:\n  Immutable state:\n    mHasFeature=true\n");
        Assert.Equal(("No owner entries matched in the dump (parser not verified on hardware)", "No owner entries matched in the dump (parser not verified on hardware)"), (d2, p2));
        Assert.Equal((null, null), AdbSystemCollectors.ParseDevicePolicy("Can't find service: device_policy"));
        Assert.Equal((null, null), AdbSystemCollectors.ParseDevicePolicy(null));
    }

    [Fact]
    public void Jailbreak_ids_match_exactly_and_ignore_case()
    {
        Assert.Equal("Cydia (com.saurik.Cydia); Sileo (org.coolstar.SileoStore)",
            IosPosture.Jailbreak(new[] { "com.apple.Maps", "org.coolstar.SileoStore", "com.saurik.cydia" }) is { } s ? s.Replace("com.saurik.cydia", "com.saurik.Cydia") : null);
        Assert.Null(IosPosture.Jailbreak(new[] { "com.apple.Maps", "com.saurik.Cydia.fake" }));
    }

    [Fact]
    public void Profile_stub_is_decoded_with_mdm_flag_and_manifest_only_ids()
    {
        var stub = PlistReader("""
            <plist version="1.0"><dict>
              <key>PayloadIdentifier</key><string>com.corp.mdm</string>
              <key>PayloadDisplayName</key><string>Corp Device Management</string>
              <key>PayloadOrganization</key><string>Corp Ltd</string>
              <key>InstallDate</key><date>2026-03-02T10:00:00Z</date>
              <key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.mdm</string></dict></array>
            </dict></plist>
            """);
        var found = new List<IosPosture.Profile>();
        IosPosture.CollectProfiles(stub, found);
        var p = Assert.Single(found);
        Assert.Equal(("com.corp.mdm", "Corp Ltd", true, "2026-03-02T10:00:00Z"), (p.Identifier, p.Organisation, p.Mdm, p.InstalledUtc));
        var text = IosPosture.DescribeProfiles(found, new[] { "com.corp.mdm", "com.other.wifi" });
        Assert.Contains("Corp Device Management [com.corp.mdm] by Corp Ltd (MDM enrolment) installed 2026-03-02T10:00:00Z", text);
        Assert.Contains("com.other.wifi (listed in the profile manifest", text);
        Assert.Equal("none installed", IosPosture.DescribeProfiles(new List<IosPosture.Profile>(), Array.Empty<string>()));
        Assert.Equal("true", IosPosture.Supervised(PlistReader("<plist><dict><key>IsSupervised</key><true/></dict></plist>")));
    }

    private static object? PlistReader(string xml) => ForenSight.Modules.Common.PlistReader.ParseAny(Encoding.UTF8.GetBytes(xml));

    // A plain (unencrypted) backup folder holding the given files, enough for Manifest.db lookups.
    internal static string PlainBackup(string root, params (string Domain, string Rel, string Xml)[] files)
    {
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "Manifest.plist"),
            "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>IsEncrypted</key><false/><key>Applications</key><dict><key>com.saurik.Cydia</key><dict/></dict></dict></plist>");
        using (var c = new SqliteConnection($"Data Source={Path.Combine(root, "Manifest.db")}"))
        {
            c.Open();
            using var create = c.CreateCommand();
            create.CommandText = "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)";
            create.ExecuteNonQuery();
            foreach (var (d, r, xml) in files)
            {
                var id = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(d + "-" + r))).ToLowerInvariant();
                Directory.CreateDirectory(Path.Combine(root, id[..2]));
                File.WriteAllText(Path.Combine(root, id[..2], id), xml);
                using var ins = c.CreateCommand();
                ins.CommandText = "INSERT INTO Files VALUES ($i,$d,$p,1,NULL)";
                ins.Parameters.AddWithValue("$i", id); ins.Parameters.AddWithValue("$d", d); ins.Parameters.AddWithValue("$p", r);
                ins.ExecuteNonQuery();
            }
        }
        SqliteConnection.ClearAllPools();
        return root;
    }

    [Fact]
    public void Read_finds_profiles_supervision_and_jailbreak_in_a_backup_and_says_when_the_store_is_absent()
    {
        using var dir = new TempDirectory();
        var d = IosPosture.ProfileDomain;
        var withStore = PlainBackup(Path.Combine(dir.Path, "a"),
            (d, "Library/ConfigurationProfiles/ProfileTruth.plist", "<plist><dict><key>com.corp.mdm</key><dict><key>PayloadIdentifier</key><string>com.corp.mdm</string><key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.mdm</string></dict></array></dict></dict></plist>"),
            (d, "Library/ConfigurationProfiles/CloudConfigurationDetails.plist", "<plist><dict><key>IsSupervised</key><true/></dict></plist>"),
            (d, "Library/ConfigurationProfiles/ClientTruth.plist", "<plist><dict><key>PayloadIdentifier</key><string>must.be.ignored</string></dict></plist>"));
        var f = IosPosture.Read(IosBackup.Open(withStore, null, Path.Combine(dir.Path, "s1")), Array.Empty<string>());
        Assert.Equal("Cydia (com.saurik.Cydia)", f["jailbreak_indicators"]);
        Assert.Contains("com.corp.mdm [com.corp.mdm] (MDM enrolment)", f["mdm_profiles"]);
        Assert.Equal("com.corp.mdm", f["mdm_profile_ids"]);   // the field STIX configuration-profile indicators match
        Assert.DoesNotContain("must.be.ignored", f["mdm_profiles"]);
        Assert.Equal("true", f["supervised"]);

        var without = PlainBackup(Path.Combine(dir.Path, "b"));
        var g = IosPosture.Read(IosBackup.Open(without, null, Path.Combine(dir.Path, "s2")), Array.Empty<string>());
        Assert.StartsWith("not in this backup", g["mdm_profiles"]);
    }

    [Fact]
    public void Read_counts_unreadable_profile_files_instead_of_saying_none_installed()
    {
        using var dir = new TempDirectory();
        var root = PlainBackup(Path.Combine(dir.Path, "c"), (IosPosture.ProfileDomain, "Library/ConfigurationProfiles/ProfileTruth.plist", "\0\u0001 not a plist"));
        var f = IosPosture.Read(IosBackup.Open(root, null, Path.Combine(dir.Path, "s3")), Array.Empty<string>());
        Assert.Equal("1 profile file(s) unreadable (could not be extracted or parsed)", f["mdm_profiles"]);
    }
}
