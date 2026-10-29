using ForenSight.Core;
using ForenSight.Modules.Mobile.Ios;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>RFU e1-e5: backup file counts, parser registry, schema gaps, coverage, evidence manifest, parallel parse.</summary>
[Collection(CollectorApkPin.Name)]
public sealed class MobileRfuTests
{
    private const string Password = "test-password-1";

    [Fact]
    public void Domain_file_counts_come_from_the_manifest_without_decrypting()
    {
        using var dir = new TempDirectory();
        var backupDir = Path.Combine(dir.Path, "backup");
        IosBackupFixture.Build(backupDir, Password, extra: new[]
        {
            ("AppDomain-net.whatsapp.WhatsApp", "Documents/ChatStorage.sqlite", new byte[] { 1 }),
            ("AppDomain-net.whatsapp.WhatsApp", "Library/x.plist", new byte[] { 2 }),
        });
        var counts = IosBackup.Open(backupDir, Password, Path.Combine(dir.Path, "s")).DomainFileCounts();
        Assert.Equal(4, counts["HomeDomain"]);
        Assert.Equal(2, counts["AppDomain-net.whatsapp.WhatsApp"]);
    }

    [Fact]
    public void Every_ios_parser_has_a_schema_and_a_briefed_sub_artifact()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "ForenSight.sln")))
            root = Path.GetDirectoryName(root) ?? throw new InvalidOperationException("repo root not found");
        using var briefs = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "src", "report-template", "src", "modules", "sub-artifact-briefs.json")));
        Assert.NotEmpty(IosParsers.Registry);
        foreach (var p in IosParsers.Registry)
        {
            Assert.NotEmpty(p.Schema);
            Assert.All(p.Schema.Values, cols => Assert.NotEmpty(cols));
            Assert.True(briefs.RootElement.TryGetProperty(p.SubArtifact, out _), $"{p.SubArtifact} has no brief");
            Assert.False(string.IsNullOrWhiteSpace(p.VerifiedOn));
        }
        Assert.Equal(IosParsers.Registry.Count, IosParsers.Registry.Select(p => (p.Domain, p.Path)).Distinct().Count());
    }
}
