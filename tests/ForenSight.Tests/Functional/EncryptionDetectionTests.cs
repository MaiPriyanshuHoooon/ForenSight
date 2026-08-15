using System.Security.Cryptography;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Self-checks for Gateway #5 Encryption/FDE Detection (docs/gateways/encryption-fde.md, Option C).
/// Synthetic fixtures only — recorded command output, synthetic sector bytes, generated files.
/// The Windows/Linux FDE-query paths are validated against RECORDED tool output (never a fabricated
/// real Windows/Linux run — dev host is macOS); the entropy/signature/severity math is validated
/// directly.
/// </summary>
public sealed class EncryptionDetectionTests
{
    // ---- Shannon entropy ---------------------------------------------------------------------

    [Fact]
    public void ShannonEntropy_is_zero_for_uniform_bytes_and_near_eight_for_random()
    {
        var zeros = new byte[4096];
        Assert.Equal(0.0, EncryptionScan.ShannonEntropy(zeros), 3);

        var random = new byte[4096];
        RandomNumberGenerator.Fill(random);
        Assert.True(EncryptionScan.ShannonEntropy(random) > 7.7,
            "random data must clear the container entropy threshold");

        Assert.Equal(0.0, EncryptionScan.ShannonEntropy(ReadOnlySpan<byte>.Empty), 3);
    }

    // ---- raw first-sector FDE signature detection --------------------------------------------

    [Fact]
    public void Detect_recognizes_bitlocker_luks_plain_ntfs_and_none()
    {
        // BitLocker: jump (eb 58 90) then OEM-ID "-FVE-FS-" at offset 3.
        var bitlocker = new byte[512];
        bitlocker[0] = 0xEB; bitlocker[1] = 0x58; bitlocker[2] = 0x90;
        WriteAscii(bitlocker, 3, "-FVE-FS-");
        Assert.True(VolumeSignatureReader.Detect(bitlocker).IsFde);
        Assert.Equal(VolumeSignature.BitLocker, VolumeSignatureReader.Detect(bitlocker));

        // LUKS: "LUKS" + 0xBA 0xBE at offset 0.
        var luks = new byte[512];
        WriteAscii(luks, 0, "LUKS");
        luks[4] = 0xBA; luks[5] = 0xBE;
        Assert.Equal(VolumeSignature.Luks, VolumeSignatureReader.Detect(luks));

        // Plain NTFS: OEM-ID "NTFS    " at offset 3 — NOT FDE.
        var ntfs = new byte[512];
        ntfs[0] = 0xEB; ntfs[1] = 0x52; ntfs[2] = 0x90;
        WriteAscii(ntfs, 3, "NTFS    ");
        Assert.False(VolumeSignatureReader.Detect(ntfs).IsFde);

        Assert.Equal(VolumeSignature.None, VolumeSignatureReader.Detect(new byte[512]));
    }

    // ---- per-OS FDE-state parsers (recorded synthetic tool output) ---------------------------

    [Fact]
    public void ParseFdesetupStatus_reads_on_and_off()
    {
        Assert.True(FdeStateParsers.ParseFdesetupStatus("FileVault is On.\n").On);
        Assert.False(FdeStateParsers.ParseFdesetupStatus("FileVault is Off.\n").On);
    }

    [Fact]
    public void ParseDiskutilApfs_pairs_volume_names_with_filevault_state()
    {
        const string output = """
        APFS Container Reference:  disk1
            APFS Volume Disk (Role):   disk1s1 (No specific role)
            Name:                      Macintosh HD (Case-insensitive)
            FileVault:                 Yes (Unlocked)

            APFS Volume Disk (Role):   disk1s2 (No specific role)
            Name:                      ScratchVol (Case-insensitive)
            FileVault:                 No
        """;

        var vols = FdeStateParsers.ParseDiskutilApfs(output);
        Assert.Equal(2, vols.Count);
        Assert.Contains(vols, v => v.Name == "Macintosh HD" && v.FileVault);
        Assert.Contains(vols, v => v.Name == "ScratchVol" && !v.FileVault);
    }

    // Gateway #11 amendment Q5: locked-vs-unlocked distinction reused from this same parser.
    [Fact]
    public void ParseDiskutilApfs_captures_locked_state()
    {
        const string output = """
        Name:                      Locked External (Case-insensitive)
        FileVault:                 Yes (Locked)

        Name:                      Unlocked External (Case-insensitive)
        FileVault:                 Yes (Unlocked)

        Name:                      Plain (Case-insensitive)
        FileVault:                 No
        """;

        var vols = FdeStateParsers.ParseDiskutilApfs(output);
        Assert.Contains(vols, v => v.Name == "Locked External" && v.Locked == true);
        Assert.Contains(vols, v => v.Name == "Unlocked External" && v.Locked == false);
        Assert.Contains(vols, v => v.Name == "Plain" && v.Locked == null);
    }

    [Fact]
    public void ParseManageBdeStatus_flags_the_encrypted_volume_active_and_the_plain_one_inactive()
    {
        const string output = """
        BitLocker Drive Encryption: Configuration Tool version 10.0.19041

        Volume C: [OSDisk]
            [OS Volume]

            Size:                 237.98 GB
            Conversion Status:    Fully Encrypted
            Percentage Encrypted: 100.0%
            Encryption Method:    XTS-AES 128
            Protection Status:    Protection On

        Volume D: [Data]
            [Data Volume]

            Size:                 100.00 GB
            Conversion Status:    Fully Decrypted
            Percentage Encrypted: 0.0%
            Protection Status:    Protection Off
        """;

        var vols = FdeStateParsers.ParseManageBdeStatus(output);
        Assert.Equal(2, vols.Count);
        var c = Assert.Single(vols, v => v.Volume == "C:");
        Assert.True(c.Active);
        Assert.Equal("XTS-AES 128", c.EncryptionMethod);
        Assert.False(Assert.Single(vols, v => v.Volume == "D:").Active);
    }

    [Fact]
    public void ParseLsblkF_extracts_crypto_luks_by_exact_fstype_field_from_raw_pairs()
    {
        // `lsblk -rno NAME,FSTYPE` — raw NAME + FSTYPE pairs, no header, no tree glyphs.
        const string output = """
        sda
        sda1 ext4
        sda2 crypto_LUKS
        cryptroot ext4
        """;

        var devices = FdeStateParsers.ParseLsblkF(output);
        var d = Assert.Single(devices);
        Assert.Equal("sda2", d.Device);
        Assert.Equal("crypto_LUKS", d.FsType);
    }

    [Fact]
    public void ParseLsblkF_does_not_match_crypto_LUKS_in_a_non_fstype_field_M4()
    {
        // M4: exact FSTYPE-field compare. A device NAME embedding the string, or an FSTYPE that
        // merely contains it as a substring, must NOT forge a Critical-FDE LUKS fact. (With
        // -rno NAME,FSTYPE a hostile LABEL="crypto_LUKS" never even reaches the output.)
        const string output = """
        crypto_LUKSx ext4
        sda9 notcrypto_LUKS
        sdb1 vfat
        """;

        Assert.Empty(FdeStateParsers.ParseLsblkF(output));
    }

    [Fact]
    public void ParseManageBdeProtectors_binds_the_recovery_password_to_its_own_protector_block_M1()
    {
        // Realistic multi-protector output: the TPM protector (with its own GUID) comes FIRST,
        // the Numerical Password protector SECOND. M1: key_id must be the Numerical Password
        // block's GUID, not the first ("TPM") ID in the output.
        const string output = """
        BitLocker Drive Encryption: Configuration Tool version 10.0.19041

        Volume C: [OSDisk]
        All Key Protectors

            TPM:
              ID: {11111111-1111-1111-1111-111111111111}
              PCR Validation Profile:
                0, 2, 4, 11

            Numerical Password:
              ID: {A1B2C3D4-1111-2222-3333-444455556666}
                Password:
                  111111-222222-333333-444444-555555-666666-777777-888888
        """;

        var (keyId, password) = FdeStateParsers.ParseManageBdeProtectors(output);
        Assert.Equal("{A1B2C3D4-1111-2222-3333-444455556666}", keyId);
        // §6 Q2: stored VERBATIM, never masked.
        Assert.Equal("111111-222222-333333-444444-555555-666666-777777-888888", password);
    }

    // ---- §9.2 file-triage: entropy container + archive bit + magic suppression ---------------

    [Fact]
    public void FileTriage_flags_a_high_entropy_sector_multiple_blob_but_not_low_entropy_or_magic_or_unaligned()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();

        long fiveMb = 5L * 1024 * 1024; // == default min size, 5242880, sector-multiple

        var container = System.IO.Path.Combine(target.Path, "blob.dat");
        // Fixed non-magic prefix (matches no signature in HasKnownMagic/IsZip) so the test is
        // deterministic — a fully random header could otherwise collide with a magic ~1/30k runs.
        WriteRandomWithPrefix(container, fiveMb, new byte[] { 0xAB, 0xCD, 0xEF, 0x12 });

        var lowEntropy = System.IO.Path.Combine(target.Path, "zeros.dat");
        File.WriteAllBytes(lowEntropy, new byte[fiveMb]);

        var gzip = System.IO.Path.Combine(target.Path, "packed.bin");
        WriteRandomWithPrefix(gzip, fiveMb, new byte[] { 0x1F, 0x8B }); // gzip magic → suppressed

        var unaligned = System.IO.Path.Combine(target.Path, "odd.dat");
        WriteRandom(unaligned, fiveMb + 1); // high entropy but size%512 != 0

        var encryptedZip = System.IO.Path.Combine(target.Path, "secret.zip");
        // PK\x03\x04, version 2 bytes, then GP flag (little-endian) with bit 0 set = encrypted.
        WriteRandomWithPrefix(encryptedZip, fiveMb, new byte[] { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x01, 0x00 });

        var ctx = Context(target, output, sidecar);
        var residue = new[] { container, lowEntropy, gzip, unaligned, encryptedZip };
        var facts = EncryptionFileTriage.Run("crossplatform.filecategory", Array.Empty<string>(), residue, ctx);

        var containerFacts = facts.Where(f => f.SubArtifact == "Potential Encrypted Container").ToList();
        Assert.Single(containerFacts);
        Assert.Equal(container, containerFacts[0].Fields["path"]);

        Assert.DoesNotContain(facts, f => f.Fields.GetValueOrDefault("path") == lowEntropy);
        Assert.DoesNotContain(facts, f => f.Fields.GetValueOrDefault("path") == gzip);
        Assert.DoesNotContain(facts, f => f.Fields.GetValueOrDefault("path") == unaligned && f.SubArtifact == "Potential Encrypted Container");

        var archive = Assert.Single(facts, f => f.SubArtifact == "Archive Encryption");
        Assert.Equal(encryptedZip, archive.Fields["path"]);
        Assert.Equal("true", archive.Fields["encrypted"]);
    }

    // ---- severity layer: state -> tier lookup ------------------------------------------------

    [Fact]
    public async Task SeverityAnalyzer_maps_states_to_tiers_and_never_emits_CriticalCsam()
    {
        var facts = new List<Fact>
        {
            Neutral("crossplatform.encryption", "FDE Volume State", ("fde_active", "true"), ("os_provider", "BitLocker")),
            Neutral("crossplatform.encryption", "FDE Volume State", ("fde_active", "false"), ("os_provider", "FileVault")),
            Neutral("crossplatform.encryption", "Volume Header Signature", ("fde_signature", "true"), ("signature", "LUKS")),
            Neutral("crossplatform.encryption", "Running Encryptor Process", ("process_name", "veracrypt")),
            Neutral("crossplatform.filecategory", "EFS Encrypted File", ("path", "/x/secret.docx")),
            Neutral("crossplatform.filecategory", "Archive Encryption", ("path", "/x/a.zip"), ("encrypted", "true")),
            Neutral("crossplatform.filecategory", "Potential Encrypted Container", ("path", "/x/blob.dat"), ("entropy", "7.99")),
        };

        var findings = await new EncryptionSeverityAnalyzer().AnalyzeAsync(Analysis(facts), CancellationToken.None);

        // Active FDE + on-disk signature + running encryptor = three Critical-FDE findings; the
        // inactive FileVault volume produces none.
        Assert.Equal(3, findings.Count(f => f.Severity == Severity.CriticalFde));
        Assert.Equal(2, findings.Count(f => f.Severity == Severity.High)); // EFS + encrypted archive
        var container = Assert.Single(findings, f => f.Severity == Severity.Medium);
        Assert.Contains("not confirmable", container.SubArtifact);
        Assert.All(findings, f => Assert.NotEqual(Severity.CriticalCsam, f.Severity));
    }

    // ---- runtime OS gating -------------------------------------------------------------------

    [Fact]
    public async Task Module_returns_empty_on_an_unsupported_host_and_never_throws_on_a_supported_one()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();

        var module = new EncryptionDetectionModule();

        var unsupported = await module.CollectAsync(
            Context(target, output, sidecar, HostOs.Unknown), CancellationToken.None);
        Assert.Empty(unsupported);

        // Forcing a supported-but-tool-absent OS (e.g. Linux lsblk on this Mac) must degrade
        // cleanly to a skipped surface, never throw.
        var forcedLinux = await module.CollectAsync(
            Context(target, output, sidecar, HostOs.Linux), CancellationToken.None);
        Assert.NotNull(forcedLinux); // whatever it found (likely empty) — the point is no throw
    }

    [Fact]
    public async Task Module_never_throws_when_forced_to_windows_and_discloses_the_bitlocker_path()
    {
        // Extends the gating pattern above to the THIRD per-OS FDE path (Windows/BitLocker):
        // manage-bde doesn't exist on this Mac, so TryRunAsync's Win32Exception catch must
        // degrade cleanly — zero facts from the BitLocker query, footprint discloses the skip,
        // never an unhandled exception. Also proves the §9.3 recovery-key stage is a true no-op
        // when QueryBitLockerAsync found zero volumes (nothing to elevate for).
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();

        var module = new EncryptionDetectionModule();
        var ctx = new CollectionContext
        {
            TargetPath = target.Path,
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            SidecarBaseDirectory = sidecar.Path,
            HostOs = HostOs.Windows,
            BitLockerRecoveryKeyOptIn = true, // opted in, but there's nothing to read — must not throw
        };

        var forcedWindows = await module.CollectAsync(ctx, CancellationToken.None);
        Assert.NotNull(forcedWindows);
        Assert.DoesNotContain(forcedWindows, f => f.SubArtifact == "BitLocker Recovery Key");
        Assert.DoesNotContain(forcedWindows, f => f.Fields.ContainsKey("recovery_password"));

        // H1: manage-bde resolves to an ABSOLUTE System32 path before any spawn, never a PATH/CWD spawn of a possibly-planted binary.
        // Off Windows that path is absent so the surface is skipped and the skip is disclosed; on Windows it exists and really runs, so the invariant there is that the spawn was disclosed at all.
        Assert.Contains(ctx.Footprint.Snapshot(), e => OperatingSystem.IsWindows()
            ? e.Detail.Contains("manage-bde")
            : e.Detail.Contains("BitLocker surface skipped"));
    }

    // ---- encryption/ sidecar dictionary + thresholds: disclosure + clean defaults ------------

    [Fact]
    public void EncryptorProcessScan_discloses_the_loaded_dictionary_name_and_sha256_when_present()
    {
        using var sidecar = new TempDirectory();
        var dir = Path.Combine(sidecar.Path, "encryption");
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, "encryptor-processes.txt");
        File.WriteAllText(file, "totally-fake-encryptor-xyz\n# a comment\n");
        var expectedHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file))).ToLowerInvariant();

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/unused",
            OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = sidecar.Path,
        };

        _ = EncryptorProcessScan.Scan("crossplatform.encryption", ctx);

        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("loaded encryptor-process dictionary 'encryptor-processes.txt'") &&
            e.Detail.Contains($"sha256={expectedHash}") &&
            e.Detail.Contains("1 custom entry"));
    }

    [Fact]
    public void EncryptorProcessScan_uses_clean_built_in_defaults_and_never_throws_when_sidecar_absent()
    {
        using var sidecar = new TempDirectory(); // exists, but no encryption/ subfolder at all

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/unused",
            OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = sidecar.Path,
        };

        var facts = EncryptorProcessScan.Scan("crossplatform.encryption", ctx); // must not throw
        Assert.NotNull(facts);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("loaded encryptor-process dictionary"));
    }

    [Fact]
    public void EncryptionSidecar_LoadThresholds_discloses_name_and_sha256_and_parses_overrides_when_present()
    {
        using var sidecar = new TempDirectory();
        var dir = Path.Combine(sidecar.Path, "encryption");
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, "thresholds.txt");
        File.WriteAllText(file, "entropy_min=7.5\nmin_size_bytes=1048576\n");
        var expectedHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(file))).ToLowerInvariant();

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/unused",
            OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = sidecar.Path,
        };

        var thresholds = ForenSight.Modules.Common.EncryptionSidecar.LoadThresholds("crossplatform.filecategory", ctx);

        Assert.Equal(7.5, thresholds.MinEntropy, 3);
        Assert.Equal(1048576L, thresholds.MinSizeBytes);
        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("loaded container-heuristic thresholds 'thresholds.txt'") &&
            e.Detail.Contains($"sha256={expectedHash}"));
    }

    [Fact]
    public void EncryptionSidecar_LoadThresholds_returns_clean_defaults_and_never_throws_when_absent()
    {
        using var sidecar = new TempDirectory(); // no encryption/thresholds.txt at all

        var footprint = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = "/unused",
            OutputDirectory = "/unused",
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = sidecar.Path,
        };

        var thresholds = ForenSight.Modules.Common.EncryptionSidecar.LoadThresholds("crossplatform.filecategory", ctx);

        Assert.Equal(EncryptionThresholds.Default.MinEntropy, thresholds.MinEntropy);
        Assert.Equal(EncryptionThresholds.Default.MinSizeBytes, thresholds.MinSizeBytes);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("loaded container-heuristic thresholds"));
    }

    // ---- Severity enum wire-format round-trip (the four-UI-tier mapping's actual C# surface) --

    [Fact]
    public void Severity_enum_round_trips_all_five_values_through_json_including_CriticalFde()
    {
        // Fact.cs has no separate "UI tier" mapping in C# — the wire-format string IS the
        // contract the report's four-tier rendering depends on. This is the concrete regression
        // guard that adding CriticalFde didn't silently reorder/rename any existing value (which
        // would break a report generated by an older tool version, or vice versa).
        foreach (var severity in Enum.GetValues<Severity>())
        {
            var json = JsonSerializer.Serialize(severity);
            var roundTripped = JsonSerializer.Deserialize<Severity>(json);
            Assert.Equal(severity, roundTripped);
        }

        Assert.Equal("\"Low\"", JsonSerializer.Serialize(Severity.Low));
        Assert.Equal("\"Medium\"", JsonSerializer.Serialize(Severity.Medium));
        Assert.Equal("\"High\"", JsonSerializer.Serialize(Severity.High));
        Assert.Equal("\"CriticalCsam\"", JsonSerializer.Serialize(Severity.CriticalCsam));
        Assert.Equal("\"CriticalFde\"", JsonSerializer.Serialize(Severity.CriticalFde));
    }

    // ---- helpers -----------------------------------------------------------------------------

    private static CollectionContext Context(TempDirectory target, TempDirectory output, TempDirectory sidecar, HostOs? os = null) =>
        new()
        {
            TargetPath = target.Path,
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            SidecarBaseDirectory = sidecar.Path,
            HostOs = os ?? HostOsDetector.Current,
        };

    private static AnalysisContext Analysis(IReadOnlyList<Fact> facts) =>
        new()
        {
            Facts = facts,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
        };

    private static Fact Neutral(string moduleId, string subArtifact, params (string Key, string Value)[] fields) =>
        new(moduleId, subArtifact, FactClassification.SystemContextMetric,
            fields.ToDictionary(f => f.Key, f => (string?)f.Value));

    private static void WriteAscii(byte[] buffer, int offset, string ascii)
    {
        for (int i = 0; i < ascii.Length; i++)
            buffer[offset + i] = (byte)ascii[i];
    }

    private static void WriteRandom(string path, long length)
    {
        using var stream = File.Create(path);
        var buffer = new byte[81920];
        long written = 0;
        while (written < length)
        {
            RandomNumberGenerator.Fill(buffer);
            int chunk = (int)Math.Min(buffer.Length, length - written);
            stream.Write(buffer, 0, chunk);
            written += chunk;
        }
    }

    private static void WriteRandomWithPrefix(string path, long length, byte[] prefix)
    {
        WriteRandom(path, length);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Write);
        stream.Write(prefix, 0, prefix.Length);
    }
}
