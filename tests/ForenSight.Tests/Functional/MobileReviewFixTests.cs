using ForenSight.Modules.Common;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Regression tests for the phone code-review findings (docs/mobile/HANDOFF.md) that are about
/// evidence correctness rather than phone safety.</summary>
public sealed class MobileReviewFixTests
{
    [Theory]
    [InlineData("+91 98765 44102", "9876544102")]
    [InlineData("Raj.K@Example.com", "raj.k@example.com")]
    [InlineData("+919876544102; +919876500001", null)]   // a group: no single person to key on
    [InlineData("a@x.com, b@y.com", null)]
    [InlineData("chat123456789012345678", null)]         // an iMessage group-chat id is not a person
    [InlineData("VK-HDFCBK", null)]
    public void Counterpart_keys_one_person_and_never_a_group(string address, string? expected)
    {
        Assert.Equal(expected, JoinKeys.Counterpart(address));
    }

    [Fact]
    public void Crash_times_come_from_the_report_header_with_its_zone_never_from_the_file_name()
    {
        using var dir = new TempDirectory();
        // .ips: JSON header line with the phone's offset. The file name says 21:14 LOCAL; the instant is 15:44Z.
        File.WriteAllText(Path.Combine(dir.Path, "WhatsApp-2025-10-25-211400.ips"),
            "{\"app_name\":\"WhatsApp\",\"timestamp\":\"2025-10-25 21:14:00.00 +0530\",\"bug_type\":\"309\"}\n{\"body\":1}\n");
        // .crash: the text form carries a Date/Time line.
        File.WriteAllText(Path.Combine(dir.Path, "Maps-2025-10-25-080000.crash"),
            "Process: Maps [123]\nDate/Time: 2025-10-25 08:00:00.123 -0700\nOS Version: iPhone OS 18.1\n");
        // No header time: the name's date is local time, so it is NOT a UTC timestamp.
        File.WriteAllText(Path.Combine(dir.Path, "Telegram-2025-10-25-093000.ips"), "{}\n");

        var rows = IosParsers.CrashLogs("mobile.ios", dir.Path).ToDictionary(f => f.Fields["file_name"]!, f => f.Fields);

        Assert.Equal(("WhatsApp", "2025-10-25T15:44:00Z", null), (rows["WhatsApp-2025-10-25-211400.ips"]["process"],
            rows["WhatsApp-2025-10-25-211400.ips"]["timestamp_utc"], rows["WhatsApp-2025-10-25-211400.ips"]["timestamp_local"]));
        Assert.Equal("2025-10-25T15:00:00Z", rows["Maps-2025-10-25-080000.crash"]["timestamp_utc"]);
        var undated = rows["Telegram-2025-10-25-093000.ips"];
        Assert.Null(undated["timestamp_utc"]);
        Assert.Equal("2025-10-25T09:30:00", undated["timestamp_local"]);
    }
}
