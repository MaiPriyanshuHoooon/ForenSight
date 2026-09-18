using System;
using System.IO;

using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The shared stock-OS path exclusions (CLAUDE.md §3.1). These assert the AXIS -- what a scanner
/// skips because it is the distribution reading itself back, and what it must never skip because a
/// person put it there.
/// </summary>
public sealed class SystemPathExclusionTests
{
    [Theory]
    // The measured offenders: Ubuntu's icon theme, MIME database, docs, software catalogue, snaps.
    [InlineData("/usr/share/icons/Yaru/16x16/mimetypes/text-x-generic.png", true)]
    [InlineData("/usr/share/mime/application/pdf.xml", true)]
    [InlineData("/usr/share/doc/curl/README", true)]
    [InlineData("/var/lib/swcatalog/icons/ubuntu/64x64/firefox.png", true)]
    [InlineData("/snap/core24/1588/etc/hosts", true)]
    [InlineData("/usr/lib/python3/dist-packages/pip/__init__.py", true)]
    // Never skipped: user space, locally installed software, and the stock binaries an IOC sweep reads.
    [InlineData("/home/priyanshu/Documents/plan.docx", false)]
    [InlineData("/root/notes.txt", false)]
    [InlineData("/usr/local/bin/custom-tool", false)]
    [InlineData("/opt/vendor/app/config.json", false)]
    [InlineData("/usr/bin/sudo", false)]
    [InlineData("/usr/sbin/sshd", false)]
    [InlineData("/etc/passwd", false)]
    [InlineData("/tmp/.systemd-helper", false)]
    public void Linux_stock_trees_are_skipped_and_user_reachable_ones_are_not(string path, bool skipped)
        => Assert.Equal(skipped, SystemPathExclusions.IsStockSystemPath(path, "/", HostOs.Linux));

    /// <summary>Rule 1: naming a stock directory as the target turns the exclusion off for that run,
    /// so an investigator who suspects one can always reach it with no flag to discover.</summary>
    [Fact]
    public void An_explicitly_targeted_stock_directory_is_walked()
    {
        const string icon = "/usr/share/icons/Yaru/16x16/mimetypes/text-x-generic.png";

        Assert.True(SystemPathExclusions.IsStockSystemPath(icon, "/", HostOs.Linux));
        Assert.False(SystemPathExclusions.IsStockSystemPath(icon, "/usr/share/icons", HostOs.Linux));
        Assert.False(SystemPathExclusions.IsStockSystemPath(icon, "/usr/share", HostOs.Linux));
    }

    /// <summary>A whole-volume target means "everywhere", which is exactly when the defaults apply.</summary>
    [Theory]
    [InlineData("/")]
    [InlineData("")]
    public void A_whole_volume_target_is_not_an_explicit_request_for_stock_trees(string target)
        => Assert.True(SystemPathExclusions.IsStockSystemPath("/usr/share/mime/globs", target, HostOs.Linux));

    [Theory]
    [InlineData(@"C:\Windows\WinSxS\amd64_something\file.dll", true)]
    [InlineData(@"C:\Windows\System32\drivers\etc\hosts", true)]
    [InlineData(@"C:\Windows\Installer\1a2b3c.msi", true)]
    [InlineData(@"C:\Windows\Logs\MeasuredBoot\0000000001-0000000001.log", true)] // W-INSTALLROOT round two
    [InlineData(@"C:\Windows\Logs\CBS\CBS.log", true)]
    [InlineData(@"C:\Users\suspect\Desktop\ledger.xlsx", false)]
    [InlineData(@"C:\Program Files\Custom\app.exe", false)]
    public void Windows_stock_trees_are_skipped(string path, bool skipped)
        => Assert.Equal(skipped, SystemPathExclusions.IsStockSystemPath(path, @"C:\", HostOs.Windows));

    [Theory]
    [InlineData("/System/Library/CoreServices/Finder.app/Contents/Info.plist", true)]
    [InlineData("/Library/Caches/com.apple.something/cache.db", true)]
    [InlineData("/Users/suspect/Documents/notes.pages", false)]
    [InlineData("/Applications/Signal.app/Contents/Resources/config.json", false)]
    public void MacOS_stock_trees_are_skipped(string path, bool skipped)
        => Assert.Equal(skipped, SystemPathExclusions.IsStockSystemPath(path, "/", HostOs.MacOS));

    [Theory]
    // Machine-generated dependency trees: a package manager downloaded these, nobody authored them.
    [InlineData("/home/priyanshu/.nuget/packages/newtonsoft.json/13.0.3/lib/net6.0/x.dll", true)]
    [InlineData("/home/priyanshu/.dotnet/sdk/8.0.404/Sdks/x.props", true)]
    [InlineData("/root/.nuget/packages/xunit/2.9.0/readme.md", true)]
    [InlineData("/usr/local/dotnet/sdk/8.0.404/Roslyn/x.json", true)]
    [InlineData("/home/dev/project/node_modules/lodash/index.js", true)]
    [InlineData("/home/dev/app/__pycache__/module.cpython-312.pyc", true)]
    // The project's OWN source beside its node_modules is still the suspect's work.
    [InlineData("/home/dev/project/src/index.js", false)]
    [InlineData("/home/priyanshu/Documents/invoice.pdf", false)]
    public void Dependency_caches_are_skipped_wherever_they_live(string path, bool skipped)
        => Assert.Equal(skipped, SystemPathExclusions.IsStockSystemPath(path, "/", HostOs.Linux));

    /// <summary>A previous run's output folder is this tool reading itself back, not evidence about
    /// the target -- 743 files from a 5.2 GB carve output on the measured host.</summary>
    [Fact]
    public void A_previous_ForenSight_output_directory_is_skipped()
    {
        var root = Path.Combine(Path.GetTempPath(), "fs-excl-" + Guid.NewGuid().ToString("N"));
        var caseDir = Path.Combine(root, "2026-LINUX-CARVE-0902");
        Directory.CreateDirectory(Path.Combine(caseDir, "carved"));
        try
        {
            File.WriteAllText(Path.Combine(caseDir, "facts.json"), "[]");
            File.WriteAllText(Path.Combine(caseDir, "report.html"), "<html></html>");

            Assert.True(SystemPathExclusions.IsOwnReportOutput(Path.Combine(caseDir, "carved", "f0001.jpg")));
            Assert.True(SystemPathExclusions.IsOwnReportOutput(Path.Combine(caseDir, "report.html")));
            // A directory with only one marker is somebody's data, not our output.
            Assert.False(SystemPathExclusions.IsOwnReportOutput(Path.Combine(root, "notes.txt")));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    /// <summary>The skip is never silent -- the disclosure names what was applied and how to override.</summary>
    [Fact]
    public void The_disclosure_names_the_prefixes_and_the_override()
    {
        var text = SystemPathExclusions.DisclosureFor("Content Extraction", 4617, "/", HostOs.Linux);

        Assert.Contains("4,617", text);
        Assert.Contains("/usr/share/", text);
        Assert.Contains("--target", text);
        Assert.Contains("/usr/local", text);   // states what is deliberately NOT skipped
    }
}
