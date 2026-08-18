using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The highest-consequence logic in the Gateway #7 finding-#7-1 driver-service cleanup: the
/// ATTRIBUTION PREDICATE that decides whether ForenSight is allowed to `sc delete` a service off a
/// seized machine, and the `sc query` census PARSER whose empty result must never be mistaken for a
/// clean machine. Both are pure, so they are tested here on any host — no Windows needed.
///
/// The predicate's contract is deliberately one-sided: the ONLY attributable shape is "the service's
/// ImagePath resolves inside ForenSight's own extraction work dir". Everything else — every
/// un-normalisable path form, every path elsewhere on the disk, and (critically) every path whose
/// FILE DOES NOT EXIST — must come out unattributable, i.e. disclosed and left untouched. The
/// removed "!File.Exists(image) ⇒ ours" arm was adversarially reachable: malware on the live target
/// could register a driver service with a nonexistent image during the acquisition window and have
/// ForenSight delete it on the examiner's credentials. These tests exist to keep it removed.
///
/// Synthetic fixtures only — no real SCM, no real case data.
/// </summary>
public sealed class DriverServiceAttributionTests
{
    private const string WorkDir = "/evidence/case1/.forensight-acquirer-ab12cd34";

    [Theory]
    // Quoted path with trailing service arguments — the old raw Trim('"') yielded `C:\x.sys" -k args`.
    [InlineData("\"C:\\Windows\\System32\\drivers\\legit.sys\" -k netsvcs")]
    [InlineData("\"C:\\Program Files\\Vendor\\driver.sys\"")]
    // Environment-variable form.
    [InlineData("%SystemRoot%\\System32\\drivers\\vendor.sys")]
    [InlineData("%SystemRoot%\\System32\\drivers\\vendor.sys -service")]
    // NT-namespace + device + UNC forms that name no resolvable DOS path.
    [InlineData("\\??\\C:\\Windows\\System32\\drivers\\vendor.sys")]
    [InlineData("\\??\\UNC\\fileserver\\share\\vendor.sys")]
    [InlineData("\\Device\\HarddiskVolume3\\Windows\\System32\\drivers\\vendor.sys")]
    [InlineData("\\\\fileserver\\share\\vendor.sys")]
    [InlineData("\\SystemRoot\\System32\\drivers\\vendor.sys")]
    // Bare Windows-dir-relative form.
    [InlineData("System32\\drivers\\vendor.sys")]
    // Unreadable / absent / malformed — `sc qc` failed, or the value was empty.
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\"C:\\unterminated.sys -k args")]
    // A path that simply does not exist anywhere: the DELETED arm's exact shape. Unattributable.
    [InlineData("C:\\Windows\\System32\\drivers\\this-file-does-not-exist-anywhere.sys")]
    [InlineData("/no/such/driver/anywhere.sys")]
    // A >MAX_PATH path — length is not evidence of ownership either.
    [InlineData("C:\\Windows\\System32\\drivers\\" +
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.sys")]
    public void Every_imagepath_form_outside_our_workdir_is_unattributable(string? imagePath)
    {
        Assert.False(MemoryAcquirerRunner.IsAcquirerWorkDirImage(imagePath, WorkDir));
    }

    [Fact]
    public void A_path_genuinely_inside_the_workdir_is_attributable()
    {
        var inside = Path.Combine(WorkDir, "DumpIt.sys");
        Assert.True(MemoryAcquirerRunner.IsAcquirerWorkDirImage(inside, WorkDir));
        // Quoted, with service arguments, and via a redundant ./ segment — still the same file.
        Assert.True(MemoryAcquirerRunner.IsAcquirerWorkDirImage($"\"{inside}\" -k acquire", WorkDir));
        Assert.True(MemoryAcquirerRunner.IsAcquirerWorkDirImage(Path.Combine(WorkDir, ".", "sub", "DumpIt.sys"), WorkDir));
    }

    [Fact]
    public void A_relative_output_dir_still_attributes_an_absolute_imagepath()
    {
        // H1: ScanRunner stores --output verbatim, so `--output ./case1` makes the work dir relative.
        // Comparing a relative work dir against an absolute ImagePath could never match, silently
        // disabling the only attribution arm there is.
        var relativeWorkDir = Path.Combine(".", "case1", ".forensight-acquirer-ab12cd34");
        var absoluteImage = Path.Combine(Path.GetFullPath(relativeWorkDir), "DumpIt.sys");

        Assert.True(MemoryAcquirerRunner.IsAcquirerWorkDirImage(absoluteImage, relativeWorkDir));
    }

    [Fact]
    public void Attribution_is_a_path_prefix_not_a_substring()
    {
        // A sibling directory whose name merely STARTS WITH the work dir's name is not inside it.
        Assert.False(MemoryAcquirerRunner.IsAcquirerWorkDirImage(WorkDir + "-other/DumpIt.sys", WorkDir));
        // ...and the work dir must not be matched by a path that merely CONTAINS it as text.
        Assert.False(MemoryAcquirerRunner.IsAcquirerWorkDirImage("/elsewhere" + WorkDir + "x/DumpIt.sys", WorkDir));
    }

    [Fact]
    public void An_unresolvable_workdir_never_attributes_anything()
    {
        Assert.False(MemoryAcquirerRunner.IsAcquirerWorkDirImage(Path.Combine(WorkDir, "DumpIt.sys"), ""));
        Assert.False(MemoryAcquirerRunner.IsAcquirerWorkDirImage(Path.Combine(WorkDir, "DumpIt.sys"), "   "));
    }

    // ---- `sc query type= driver state= all` census parser ----

    // Realistic sc.exe output shape: SERVICE_NAME/DISPLAY_NAME/TYPE/STATE/... blocks, blank-line
    // separated, CRLF line endings.
    private static string Census(params string[] names) =>
        string.Concat(names.Select(n =>
            $"SERVICE_NAME: {n}\r\n" +
            $"DISPLAY_NAME: {n} Driver\r\n" +
            "        TYPE               : 1  KERNEL_DRIVER\r\n" +
            "        STATE              : 4  RUNNING\r\n" +
            "                                (STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)\r\n" +
            "        WIN32_EXIT_CODE    : 0  (0x0)\r\n" +
            "        SERVICE_EXIT_CODE  : 0  (0x0)\r\n" +
            "        CHECKPOINT         : 0x0\r\n" +
            "        WAIT_HINT          : 0x0\r\n\r\n"));

    private static readonly string[] TwelveDrivers =
    {
        "ACPI", "AFD", "afunix", "AppID", "AsyncMac", "atapi", "Beep", "BthEnum",
        "CNG", "condrv", "disk", "Dumpit",
    };

    [Fact]
    public void Parser_extracts_every_service_name_from_realistic_census_output()
    {
        var parsed = MemoryAcquirerRunner.ParseDriverServiceNames(Census(TwelveDrivers));

        Assert.NotNull(parsed);
        Assert.Equal(TwelveDrivers.Length, parsed!.Count);
        Assert.All(TwelveDrivers, n => Assert.Contains(n, parsed));
        // Names compare case-insensitively, the way SCM treats them.
        Assert.Contains("dumpit", parsed);
    }

    [Theory]
    // Census ran fine but produced nothing — no Windows install has zero driver services.
    [InlineData("")]
    // sc.exe truncated the enumeration for want of a large enough buffer.
    [InlineData("SERVICE_NAME: ACPI\r\nDISPLAY_NAME: ACPI Driver\r\n\r\nThe data area passed to a system call is too small.\r\n")]
    // Locale/format drift: the label is not the one the parser keys on, so it reads nothing.
    [InlineData("NOM_DU_SERVICE: ACPI\r\nNOM_AFFICHE: Pilote ACPI\r\n\r\nNOM_DU_SERVICE: AFD\r\n")]
    // Garbage / an error page instead of a census.
    [InlineData("[SC] EnumServicesStatus: OpenSCManager FAILED 5:\r\n\r\nAccess is denied.\r\n")]
    public void Implausibly_small_parse_degrades_to_could_not_confirm_never_to_an_empty_set(string stdout)
    {
        // B4/CLAUDE.md broken-vs-legitimately-empty: null routes to the honest "cleanup COULD NOT BE
        // CONFIRMED" branch; an empty set would route to the REASSURING "left no SCM service behind"
        // branch, which is exactly the wrong thing to tell a court.
        Assert.Null(MemoryAcquirerRunner.ParseDriverServiceNames(stdout));
    }

    [Fact]
    public void A_handful_of_parsed_names_is_still_treated_as_a_failed_census()
    {
        Assert.Null(MemoryAcquirerRunner.ParseDriverServiceNames(Census("ACPI", "AFD", "atapi")));
    }
}
