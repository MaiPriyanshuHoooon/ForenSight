using System.CommandLine;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using ForenSight.Cli;
using ForenSight.Core;
using ForenSight.Modules.Licensing;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// `triage update apply|rollback` (ship plan §1.3/§1.5). These assert the REFUSALS, because that is
/// the whole security value: a bundle whose manifest signature, file hashes or file list does not
/// match must install nothing at all, and a rollback below the signed floor must be refused until it
/// is explicitly forced and disclosed.
/// </summary>
public sealed class UpdateBundleTests
{
    private static readonly byte[] Payload = "real binary"u8.ToArray();

    [Fact]
    public void A_signed_bundle_installs_and_flips_the_pointer()
    {
        using var temp = new TempDirectory();
        var zip = BuildBundle(temp.Path, "1.0.0", "0.0.0");

        Assert.Equal(0, Run("update", "apply", zip, "--medium", Medium(temp)));
        Assert.True(File.Exists(Path.Combine(Medium(temp), "versions", "1.0.0", "forensight")));
        Assert.True(File.Exists(Path.Combine(Medium(temp), "versions", "1.0.0", "bundle.manifest")));
        Assert.Equal("1.0.0", File.ReadAllText(Path.Combine(Medium(temp), "current")).Trim());
    }

    [Fact]
    public void A_manifest_edited_after_signing_installs_nothing()
    {
        using var temp = new TempDirectory();
        var zip = BuildBundle(temp.Path, "1.0.0", "0.0.0", tamperManifestAfterSigning: true);

        Assert.Equal(1, Run("update", "apply", zip, "--medium", Medium(temp)));
        Assert.False(Directory.Exists(Path.Combine(Medium(temp), "versions", "1.0.0")));
        Assert.False(File.Exists(Path.Combine(Medium(temp), "current")));
    }

    [Fact]
    public void A_file_the_signed_manifest_does_not_list_installs_nothing()
    {
        using var temp = new TempDirectory();
        var zip = BuildBundle(temp.Path, "1.0.0", "0.0.0", extraZipEntry: "evil.dylib");

        Assert.Equal(1, Run("update", "apply", zip, "--medium", Medium(temp)));
        Assert.False(Directory.Exists(Path.Combine(Medium(temp), "versions", "1.0.0")));
    }

    [Fact]
    public void A_truncated_zip_with_a_valid_signature_is_a_clean_refusal_that_installs_nothing()
    {
        using var temp = new TempDirectory();
        var zip = BuildBundle(temp.Path, "1.0.0", "0.0.0");
        var bytes = File.ReadAllBytes(zip);
        File.WriteAllBytes(zip, bytes[..(bytes.Length / 2)]); // no end-of-central-directory: ZipFile.OpenRead throws InvalidDataException

        var outcome = ToolUpdater.Apply(zip, Medium(temp));

        Assert.False(outcome.Ok);
        Assert.StartsWith("REFUSED: the bundle zip is corrupt or truncated", outcome.Lines[^1], StringComparison.Ordinal);
        Assert.Equal(1, Run("update", "apply", zip, "--medium", Medium(temp)));
        Assert.False(Directory.Exists(Path.Combine(Medium(temp), "versions")));
        Assert.False(File.Exists(Path.Combine(Medium(temp), "current")));
    }

    [Fact]
    public void Rollback_below_the_floor_is_refused_until_forced_and_then_disclosed()
    {
        using var temp = new TempDirectory();
        var medium = Medium(temp);
        Assert.Equal(0, Run("update", "apply", BuildBundle(temp.Path, "1.0.0", "0.0.0"), "--medium", medium));
        Assert.Equal(0, Run("update", "apply", BuildBundle(temp.Path, "1.1.0", "1.1.0"), "--medium", medium));

        Assert.Equal(1, Run("update", "rollback", "--medium", medium));
        Assert.Equal("1.1.0", File.ReadAllText(Path.Combine(medium, "current")).Trim());
        Assert.Empty(ToolMedium.Disclosures(medium));

        Assert.Equal(0, Run("update", "rollback", "--force-rollback", "--medium", medium));
        Assert.Equal("1.0.0", File.ReadAllText(Path.Combine(medium, "current")).Trim());
        Assert.Contains(ToolMedium.Disclosures(medium), line => line.Contains("FORCED ROLLBACK", StringComparison.Ordinal));

        // The version rolled away from is never deleted — that is the whole rollback mechanism.
        Assert.True(Directory.Exists(Path.Combine(medium, "versions", "1.1.0")));
        Assert.Equal(0, Run("update", "rollback", "--to", "1.1.0", "--medium", medium));
        Assert.Equal("1.1.0", File.ReadAllText(Path.Combine(medium, "current")).Trim());
    }

    [Fact]
    public void Version_pointer_state_names_the_installed_version_and_flags_a_mismatch()
    {
        using var temp = new TempDirectory();
        var medium = Medium(temp);

        // Not an update-managed medium: honest absence, never a blank or an invented version.
        Assert.Null(ToolMedium.CurrentVersion(medium));
        Assert.Equal("Not an update-managed medium", ToolMedium.VersionPointerState("0.9.0", null));

        Assert.Equal(0, Run("update", "apply", BuildBundle(temp.Path, "1.0.0", "0.0.0"), "--medium", medium));
        Assert.Equal("1.0.0", ToolMedium.CurrentVersion(medium));
        Assert.Equal("Matches the running build", ToolMedium.VersionPointerState("1.0.0", "1.0.0"));

        Assert.Equal(0, Run("update", "apply", BuildBundle(temp.Path, "1.1.0", "0.0.0"), "--medium", medium));
        var state = ToolMedium.VersionPointerState("1.0.0", ToolMedium.CurrentVersion(medium));
        Assert.Contains("MISMATCH", state, StringComparison.Ordinal);
        Assert.Contains("1.1.0", state, StringComparison.Ordinal);
        Assert.Contains("1.0.0", state, StringComparison.Ordinal);
    }

    [Fact]
    public void A_pointer_naming_a_path_is_not_trusted_as_a_version()
    {
        using var temp = new TempDirectory();
        var medium = Directory.CreateDirectory(Medium(temp)).FullName;
        File.WriteAllText(Path.Combine(medium, ToolMedium.PointerFileName), "../elsewhere\n");
        Assert.Null(ToolMedium.CurrentVersion(medium));
    }

    private static string Medium(TempDirectory temp) => Path.Combine(temp.Path, "medium");

    private static int Run(params string[] args)
    {
        var root = new RootCommand("test");
        root.Subcommands.Add(UpdateCommand.Create());
        return root.Parse(args).Invoke();
    }

    /// <summary>Builds the three sibling files tools/build-bundle.py produces, signed with the dev RELEASE key whose public half the binary embeds (§17.0(a)).</summary>
    private static string BuildBundle(string dir, string version, string minRollback,
                                      bool tamperManifestAfterSigning = false, string? extraZipEntry = null)
    {
        var stem = Path.Combine(Directory.CreateDirectory(Path.Combine(dir, "dist")).FullName, $"forensight-{version}-test");
        var zipPath = stem + ".zip";
        using (var zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            Write(zip, "forensight", Payload);
            if (extraZipEntry is not null)
                Write(zip, extraZipEntry, "injected"u8.ToArray());
        }

        var manifest = new BundleManifest(version, "test-rid", minRollback, DateTimeOffset.UtcNow,
            new List<BundleFile>
            {
                new("forensight", Convert.ToHexString(SHA256.HashData(Payload)).ToLowerInvariant(), Payload.Length),
            });
        var bytes = JsonSerializer.SerializeToUtf8Bytes(manifest, ForenSightJsonContext.Default.BundleManifest);

        var seed = Convert.FromBase64String(JsonDocument
            .Parse(File.ReadAllText(ForenSight.Tests.ForensicIntegrity.DevLicense.ReleaseBundlePath))
            .RootElement.GetProperty("ed25519_seed_b64").GetString()!);
        File.WriteAllBytes(stem + ".manifest.sig", Ed25519Signing.Sign(seed, bytes));

        if (tamperManifestAfterSigning)
            bytes = JsonSerializer.SerializeToUtf8Bytes(manifest with { Rid = "swapped-rid" },
                ForenSightJsonContext.Default.BundleManifest);
        File.WriteAllBytes(stem + ".manifest", bytes);
        return zipPath;
    }

    private static void Write(ZipArchive zip, string path, byte[] content)
    {
        using var stream = zip.CreateEntry(path).Open();
        stream.Write(content);
    }
}
