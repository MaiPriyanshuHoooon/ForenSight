using ForenSight.Gui.Models;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The GUI's default licence lookup used to be one hardcoded filename, "license.forensight", and
/// nothing else. Every licence this project issues is named "&lt;something&gt;.lic" — the CLI takes
/// an explicit --license path so it never had to care — so a stick that plainly carried a valid
/// licence showed "Unlicensed" in the GUI, which reads to an operator as the licence being refused.
///
/// Widening WHICH file is read is not a weakening of the gate: LicenseGate still verifies the
/// Ed25519 signature and the bound device fingerprint, so an unsigned or foreign licence fails
/// exactly as before. These tests pin the discovery rules only.
/// </summary>
public sealed class GuiLicenceDiscoveryTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "forensight-lic-" + Guid.NewGuid().ToString("N"));

    public GuiLicenceDiscoveryTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private string Touch(string name)
    {
        var p = Path.Combine(_dir, name);
        File.WriteAllText(p, "{}");
        return p;
    }

    [Fact]
    public void The_canonical_name_wins_whenever_it_is_present()
    {
        var canonical = Touch("license.forensight");
        Touch("other.lic");

        Assert.Equal(canonical, ScanSession.ResolveDefaultLicensePath(_dir));
    }

    [Fact]
    public void A_single_lic_file_beside_the_program_is_found()
    {
        var only = Touch("forensight.lic");

        Assert.Equal(only, ScanSession.ResolveDefaultLicensePath(_dir));
    }

    /// <summary>Two candidates is an ambiguous stick. Picking one for the operator would be a guess,
    /// so the canonical path is returned and the Licensing tab tells them to Browse.</summary>
    [Fact]
    public void Two_candidates_are_left_for_the_operator_to_choose_between()
    {
        Touch("one.lic");
        Touch("two.lic");

        Assert.Equal(Path.Combine(_dir, "license.forensight"), ScanSession.ResolveDefaultLicensePath(_dir));
    }

    [Fact]
    public void An_empty_directory_falls_back_to_the_canonical_path()
    {
        Assert.Equal(Path.Combine(_dir, "license.forensight"), ScanSession.ResolveDefaultLicensePath(_dir));
    }

    /// <summary>Unrelated files are not licences, however much they sit beside the program.</summary>
    [Fact]
    public void Files_that_are_not_licences_are_ignored()
    {
        Touch("report.html");
        Touch("notes.txt");

        Assert.Equal(Path.Combine(_dir, "license.forensight"), ScanSession.ResolveDefaultLicensePath(_dir));
    }

    /// <summary>A directory that cannot be read is a missing licence, not a crash.</summary>
    [Fact]
    public void A_missing_directory_does_not_throw()
    {
        var gone = Path.Combine(_dir, "does-not-exist");

        Assert.Equal(Path.Combine(gone, "license.forensight"), ScanSession.ResolveDefaultLicensePath(gone));
    }
}
