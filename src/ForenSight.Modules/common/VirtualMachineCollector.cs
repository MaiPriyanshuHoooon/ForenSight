using System.Xml.Linq;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Virtual Machine intelligence, in two halves.
///
/// The INVENTORY half reads the hypervisor's own registry of machines. That names VMs whose disks
/// live on media not attached to this host — the same seizure-scope finding VeraCrypt's history
/// produces, and just as easy to walk past.
///
/// The DISK half reads a virtual disk's header for format and virtual size, and then says out loud
/// that the contents were NOT examined. A VM disk is a filesystem the scan walked straight past;
/// silence about it reads as "nothing found", which is precisely the invisible-failure mode this
/// codebase treats as a bug. A 220GB unexamined disk on an otherwise clean host is the finding.
///
/// Header bytes only — no virtual disk is ever mounted, attached, or parsed beyond its header.
/// </summary>
internal static class VirtualMachineCollector
{
    public const string InventorySubArtifact = "Virtual Machine Apps";
    public const string DiskSubArtifact = "Virtual Machine Disk Files";

    private const long MaxConfigBytes = 8 * 1024 * 1024;

    /// <summary>Registry files that existed this run — lets an empty result distinguish
    /// "no hypervisor" from "hypervisor with nothing registered".</summary>
    [ThreadStatic] private static List<string>? _registriesSeen;
    private static List<string> RegistriesSeen => _registriesSeen ??= new List<string>();

    public static IReadOnlyList<Fact> Collect(string moduleId, IReadOnlyList<Fact> walkFacts, CollectionContext context)
    {
        var facts = new List<Fact>();
        RegistriesSeen.Clear();
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);

        foreach (var home in homes)
        {
            facts.AddRange(VmwareInventory(moduleId, home, context));
            facts.AddRange(VirtualBoxInventory(moduleId, home, context));
        }

        var offHost = facts.Count(f => f.Fields.GetValueOrDefault("config_present") == "False"
                                    || f.Fields.GetValueOrDefault("remote_path") == "True");
        context.Footprint.Record(FootprintKind.Other, moduleId, facts.Count == 0
            ? (RegistriesSeen.Count == 0
                ? $"{InventorySubArtifact}: no hypervisor machine registry was found, so no VM inventory could be read. " +
                  "That is 'no registry present', NOT 'no virtual machine exists' — a VM run from portable media, or one " +
                  "whose hypervisor was uninstalled, leaves no entry here."
                : $"{InventorySubArtifact}: {RegistriesSeen.Count} hypervisor registry file(s) EXIST and were parsed — " +
                  string.Join(", ", RegistriesSeen) + " — but contain zero registered machines. This is a hypervisor " +
                  "installed with no VM registered to it, which is a different finding from no registry at all.")
            : $"{InventorySubArtifact}: {facts.Count} registered virtual machine(s) found, of which {offHost} " +
              "reference a configuration path that does NOT resolve on this host. A non-resolving path means the VM's " +
              "files are on storage that is not attached — external media, a network share, or a deleted directory — " +
              "and that storage holds a complete filesystem this scan has not seen. No VM was started and no disk was mounted.");

        // The disk half rides the walk's own "Virtual Machine Disk Files" matches rather than
        // re-walking: the catalog already found them, so this only adds the header read.
        var diskCandidates = walkFacts.Where(f =>
                     f.Fields.GetValueOrDefault("category") == "Virtual Machine Disk Files" &&
                     f.Fields.GetValueOrDefault("path") is not null).ToList();
        if (diskCandidates.Count == 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{DiskSubArtifact}: the catalog walk matched no virtual disk image, so no disk header was read. " +
                "That is 'no disk found at a catalog location', NOT 'no virtual disk exists' — an image outside the " +
                "catalog's directories, or on media not attached, is not visible to this stage.");

        foreach (var fact in walkFacts.Where(f =>
                     f.Fields.GetValueOrDefault("category") == "Virtual Machine Disk Files" &&
                     f.Fields.GetValueOrDefault("path") is not null))
        {
            var disk = DiskHeader(moduleId, fact.Fields["path"]!, context);
            if (disk is not null)
                facts.Add(disk);
        }

        return facts;
    }

    // ---- inventory ----

    private static IEnumerable<Fact> VmwareInventory(string moduleId, string home, CollectionContext context)
    {
        foreach (var path in new[]
                 {
                     Path.Combine(home, "Library", "Application Support", "VMware Fusion", "vmInventory"),
                     Path.Combine(home, "AppData", "Roaming", "VMware", "inventory.vmls"),
                 })
        {
            if (!File.Exists(path))
                continue;

            RegistriesSeen.Add(path);
            var settings = KeyValueConfig(path, moduleId, InventorySubArtifact, context);
            if (settings is null)
                continue;

            // Entries are keyed vmlist<N>.<field>; group by the numeric prefix.
            foreach (var group in settings.Keys
                         .Where(k => k.StartsWith("vmlist", StringComparison.OrdinalIgnoreCase) && k.Contains('.'))
                         .GroupBy(k => k[..k.IndexOf('.')], StringComparer.OrdinalIgnoreCase))
            {
                string? Field(string name) =>
                    settings.TryGetValue($"{group.Key}.{name}", out var v) && v.Length > 0 ? v : null;

                var config = Field("config");
                if (string.IsNullOrEmpty(config))
                    continue;

                yield return new Fact(moduleId, InventorySubArtifact, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["record_type"] = "vm inventory",
                        ["hypervisor"] = "VMware",
                        ["vm_name"] = SuspectText.Clean(Field("DisplayName")),
                        ["config_path"] = SuspectText.Clean(config),
                        // False here is the seizure-scope signal: the VM's files are elsewhere.
                        ["config_present"] = PathLocality.ExistsLocally(config, moduleId, InventorySubArtifact, context.Footprint)?.ToString(),
                        ["remote_path"] = PathLocality.IsRemote(config) ? "True" : null,
                        ["vm_uuid"] = Field("UUID"),
                        // "locked" means the VM was running or was not shut down cleanly, which
                        // implies a memory/suspend state file alongside the disk.
                        ["state"] = Field("State"),
                        ["is_clone"] = Field("IsClone"),
                        ["registry_source"] = path,
                    });
            }
        }
    }

    private static IEnumerable<Fact> VirtualBoxInventory(string moduleId, string home, CollectionContext context)
    {
        foreach (var path in new[]
                 {
                     Path.Combine(home, "Library", "VirtualBox", "VirtualBox.xml"),
                     Path.Combine(home, ".config", "VirtualBox", "VirtualBox.xml"),
                     Path.Combine(home, ".VirtualBox", "VirtualBox.xml"),
                 })
        {
            if (!File.Exists(path))
                continue;

            RegistriesSeen.Add(path);
            XDocument document;
            try
            {
                using var stream = UnlockedFileReader.OpenRegular(path);
                var bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxConfigBytes);
                using var reader = System.Xml.XmlReader.Create(new MemoryStream(bytes),
                    new System.Xml.XmlReaderSettings { DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null });
                document = XDocument.Load(reader);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Xml.XmlException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{InventorySubArtifact}: '{path}' not read — {ex.GetType().Name}: {ex.Message}.");
                continue;
            }

            foreach (var entry in document.Descendants().Where(e => e.Name.LocalName == "MachineEntry"))
            {
                var source = entry.Attribute("src")?.Value;
                if (string.IsNullOrEmpty(source))
                    continue;

                yield return new Fact(moduleId, InventorySubArtifact, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["record_type"] = "vm inventory",
                        ["hypervisor"] = "VirtualBox",
                        ["vm_name"] = SuspectText.Clean(Path.GetFileNameWithoutExtension(source)),
                        ["config_path"] = SuspectText.Clean(source),
                        ["config_present"] = PathLocality.ExistsLocally(source, moduleId, InventorySubArtifact, context.Footprint)?.ToString(),
                        ["remote_path"] = PathLocality.IsRemote(source) ? "True" : null,
                        ["vm_uuid"] = entry.Attribute("uuid")?.Value,
                        ["registry_source"] = path,
                    });
            }
        }
    }

    // ---- virtual disk headers ----

    private static Fact? DiskHeader(string moduleId, string path, CollectionContext context)
    {
        byte[] header;
        long fileSize;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
                return null;
            fileSize = info.Length;
            using var stream = UnlockedFileReader.OpenRegular(path);
            header = new byte[Math.Min(2048, fileSize)];
            // A single Read may return short on any stream; a truncated header can fall below the
            // VDI/VHDX length guards and silently downgrade a real image to "magic not matched".
            var read = stream.ReadAtLeast(header, header.Length, throwOnEndOfStream: false);
            if (read < header.Length)
                header = header[..read];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{DiskSubArtifact}: '{path}' header not read — {ex.GetType().Name}: {ex.Message}.");
            return null;
        }

        var (format, virtualSize) = Identify(header, path);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{DiskSubArtifact}: '{path}' — {format}, {fileSize:N0} bytes allocated on disk" +
            (virtualSize is { } vs ? $", {vs:N0} bytes virtual capacity" : "") +
            ". Only this disk's HEADER was read. Its CONTENTS WERE NOT EXAMINED: a virtual disk holds a complete " +
            "filesystem that this scan did not enter, so nothing in this report says anything about what is inside " +
            "it. Absence of findings for this machine is NOT evidence the disk is clean — it must be attached and " +
            "scanned separately.");

        return new Fact(moduleId, DiskSubArtifact, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["record_type"] = "virtual disk header",
                ["path"] = path,
                ["disk_format"] = format,
                ["allocated_bytes"] = fileSize.ToString(),
                ["virtual_capacity_bytes"] = virtualSize?.ToString(),
                // Sparse allocation is normal, but a large gap also means most of the virtual
                // surface has never been written — useful when planning lab time.
                ["sparse"] = virtualSize is { } v && v > fileSize ? "True" : null,
                ["contents_examined"] = "False",
                ["examination_note"] = "HEADER ONLY. This virtual disk contains a filesystem that was NOT scanned. " +
                                       "No finding in this report — and no ABSENCE of a finding — applies to its " +
                                       "contents. Attach and scan it separately.",
                ["modified_utc"] = FileTimestamps.LastWriteUtc(path),
            });
    }

    /// <summary>Format and declared virtual capacity from the header alone.</summary>
    private static (string Format, long? VirtualSize) Identify(byte[] header, string path)
    {
        var extension = Path.GetExtension(path).TrimStart('.').ToUpperInvariant();

        // QCOW2: "QFI\xfb", then version (u32 BE) and virtual size at offset 24 (u64 BE).
        if (header.Length >= 32 && header[0] == 'Q' && header[1] == 'F' && header[2] == 'I' && header[3] == 0xFB)
        {
            var version = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(4, 4));
            var size = System.Buffers.Binary.BinaryPrimitives.ReadInt64BigEndian(header.AsSpan(24, 8));
            return ($"QCOW{version}", size > 0 ? size : null);
        }

        // VMDK sparse extent: "KDMV" magic, capacity in 512-byte sectors at offset 12 (u64 LE).
        if (header.Length >= 20 && header[0] == 'K' && header[1] == 'D' && header[2] == 'M' && header[3] == 'V')
        {
            var sectors = System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(12, 8));
            return ("VMDK (sparse extent)", sectors > 0 ? sectors * 512 : null);
        }

        // VMDK descriptor: a plain-text file naming its extents.
        if (header.Length >= 21 && System.Text.Encoding.ASCII.GetString(header, 0, 21) == "# Disk DescriptorFile")
            return ("VMDK (text descriptor)", null);

        // VDI: VirtualBox writes VDI_IMAGE_SIGNATURE (0xBEDA107F) natively, so a real image has the
        // bytes 7F 10 DA BE at offset 0x40 — which read little-endian is 0xBEDA107F, NOT 0x7F10DABE.
        // Comparing against the byte-reversed constant matched no real VDI ever produced.
        if (header.Length >= 0x178 &&
            System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(64, 4)) == 0xBEDA107F)
        {
            var size = System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(0x170, 8));
            return ("VDI", size > 0 ? size : null);
        }

        // VHDX: the ASCII signature "vhdxfile" at offset 0.
        if (header.Length >= 8 && System.Text.Encoding.ASCII.GetString(header, 0, 8) == "vhdxfile")
            return ("VHDX", null);

        // The VHD footer lives at the END of the file, which this header read deliberately does
        // not seek to — say "declared by extension" rather than pretend the magic was checked.
        return (extension.Length > 0 ? $"{extension} (declared by file extension; magic not matched in header)"
                                     : "unrecognised", null);
    }

    private static Dictionary<string, string>? KeyValueConfig(
        string path, string moduleId, string subArtifact, CollectionContext context)
    {
        try
        {
            using var stream = UnlockedFileReader.OpenRegular(path);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream, MaxConfigBytes);
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var line in System.Text.Encoding.UTF8.GetString(bytes).Split('\n'))
            {
                var separator = line.IndexOf('=');
                if (separator <= 0)
                    continue;
                map[line[..separator].Trim()] = line[(separator + 1)..].Trim().Trim('"');
            }
            return map;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: '{path}' not read — {ex.GetType().Name}: {ex.Message}.");
            return null;
        }
    }

}
