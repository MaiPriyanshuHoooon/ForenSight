using System.Security.Cryptography;
using ForenSight.Modules.Mobile.Ios;
using ForenSight.Tests.Functional;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>The newer phone readers (iPhone SIM, setup history, Bluetooth; Android SIM, setup, notifications, Wi-Fi keys) write nothing to the backup they read, open no socket and start no shell string.</summary>
public sealed class NewPhoneReadersIntegrityTests
{
    private static string Snapshot(string root) => string.Join("\n", Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal).Select(f =>
        $"{Path.GetRelativePath(root, f)}|{File.GetLastWriteTimeUtc(f):O}|{File.GetCreationTimeUtc(f):O}|{Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(f)))}"))
        + "\n" + string.Join("\n", Directory.EnumerateDirectories(root, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal).Select(d => Path.GetRelativePath(root, d)));

    [Fact]
    public void Reading_the_backup_with_the_new_ios_readers_leaves_the_backup_folder_byte_and_time_identical()
    {
        var usage = PlainIosBackup.Sqlite("CREATE TABLE subscriber_info (subscriber_id TEXT, subscriber_mdn TEXT, last_update_time REAL, slot_id INTEGER); INSERT INTO subscriber_info VALUES ('89910000000000000001','+910000000001',700000000,1);");
        var paired = PlainIosBackup.Sqlite("CREATE TABLE PairedDevices (Name TEXT, Address TEXT, LastSeenTime REAL, LastConnectionTime REAL, Tags TEXT, iCloudIdentifier TEXT); INSERT INTO PairedDevices VALUES ('Watch','Public AA:BB:CC:DD:EE:10',1,2,'a',NULL);");
        var plist = PlainIosBackup.Plist("<key>SetupDone</key><true/>");
        using var fx = PlainIosBackup.Create(
            ("WirelessDomain", "Library/Databases/CellularUsage.db", usage),
            ("HomeDomain", "Library/Preferences/com.apple.purplebuddy.plist", plist),
            ("SysSharedContainerDomain-systemgroup.com.apple.bluetooth", "Library/Database/com.apple.MobileBluetooth.ledevices.paired.db", paired));
        var before = Snapshot(fx.Root);
        var parent = Directory.GetParent(fx.Root)!.FullName;
        var entriesBefore = Directory.GetFileSystemEntries(parent).Order().ToArray();

        var backup = fx.Open();
        Assert.NotEmpty(IosSim.Read(backup, "mobile.ios").Facts);
        Assert.NotEmpty(IosSetupHistory.Read(backup, "mobile.ios").Facts);
        Assert.NotEmpty(IosBluetooth.Read(backup, "mobile.ios").Facts);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();

        Assert.Equal(before, Snapshot(fx.Root));
        Assert.Equal(entriesBefore.Where(e => !e.EndsWith("scratch")), Directory.GetFileSystemEntries(parent).Order().Where(e => !e.EndsWith("scratch"))); // only the run's own scratch folder appears
    }

    private static readonly string[] NewFiles =
    {
        "src/ForenSight.Modules/mobile/ios/IosSim.cs", "src/ForenSight.Modules/mobile/ios/IosSetupHistory.cs", "src/ForenSight.Modules/mobile/ios/IosBluetooth.cs",
        "src/ForenSight.Modules/mobile/ios/IosOsFiles.cs", "src/ForenSight.Modules/mobile/ios/IosParsersOs.cs",
        "src/ForenSight.Modules/mobile/android/AndroidSimCards.cs", "src/ForenSight.Modules/mobile/android/AndroidSetupHistory.cs",
        "src/ForenSight.Modules/mobile/android/AndroidNotifications.cs", "src/ForenSight.Modules/mobile/android/AndroidWifiKeys.cs",
    };

    [Fact]
    public void The_new_readers_open_no_socket_start_no_shell_and_write_no_files()
    {
        foreach (var rel in NewFiles)
        {
            var src = File.ReadAllText(Path.Combine(CorrelationKit.RepoRoot(), rel));
            foreach (var banned in new[] { "HttpClient", "System.Net.Sockets", "TcpClient", "UdpClient", "Dns.", "Process.Start", "ProcessStartInfo", "\"/bin/sh\"", "\"cmd.exe\"", "File.Write", "File.Create", "File.Append", "File.Delete", "File.Move", "Directory.Create", "FileMode.Create", "FileAccess.Write" })
                Assert.False(src.Contains(banned, StringComparison.Ordinal), $"{rel} contains {banned}");
        }
    }

    [Fact]
    public void The_android_wifi_helper_and_setup_reads_go_through_argument_arrays()
    {
        var wifi = File.ReadAllText(Path.Combine(CorrelationKit.RepoRoot(), "src/ForenSight.Modules/mobile/android/AndroidWifiKeys.cs"));
        Assert.Contains("new[] { \"shell\", \"pm\", \"path\", CollectorSession.Package }", wifi);
        Assert.Contains("new[] { \"shell\", \"CLASSPATH=\" + apk, \"app_process\", \"/system/bin\", HelperClass }", wifi);
        var module = File.ReadAllText(Path.Combine(CorrelationKit.RepoRoot(), "src/ForenSight.Modules/mobile/android/AndroidPhoneModule.cs"));
        Assert.Contains("new[] { \"shell\", \"stat\", \"-c\", \"%Y:%n\" }.Concat(AndroidSetupHistory.StorageFolders)", module);
        Assert.Contains("\"dumpsys\", \"notification\", \"--noredact\"", module);
    }
}
