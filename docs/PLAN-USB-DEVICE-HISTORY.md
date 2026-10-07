# Plan — USB Device History, all three OSes (extension of an approved gateway)

**Status:** plan, 2026-10-07. Extends the already-approved **USB Device History / Mounted Devices**
sub-artifacts of `docs/gateways/os-artifacts-metrics.md` (§7 scope; §4 Option B: hive and file
parse, no live API). No new gateway review is needed. The operator pre-authorised "do the
recommended option", so where there was a choice, this doc picks one.

**Operator complaint.** On all three OSes a device row should show hardware fields (vendor,
product, VID/PID, serial, revision, type, capacity), times (first connected, last connected, last
removed), user attribution, and volume fields (drive letter or mount point, label, volume GUID,
VSN, filesystem). What exists today:

| OS | Today | Gap |
|---|---|---|
| Windows | `UsbRegistryCollector` reads `Enum\USBSTOR` and raw `MountedDevices` only | USB History table **missing** on modern hosts (§0); no real times, no users, MountedDevices not linked to devices |
| macOS | live `SPUSBDataType` snapshot plus volume **names** from Finder FavoriteVolumes | No volume UUID, capacity, user or flags decoded (they are in the bookmark, §3); no times |
| Linux | live `/sys/bus/usb` snapshot | No history at all. The kernel lines that hold it are hard-excluded as noise by `LinuxLogTargets` |

---

## 0. Why the Windows "USB Device History" table did not appear (root cause)

1. **`UsbRegistryCollector` reads `Enum\USBSTOR` only.** That key holds only devices driven by the
   legacy Bulk-Only-Transport driver (`USBSTOR.SYS`). Today's common devices register elsewhere:
   - **UAS** devices (USB 3 SSDs and most NVMe/SATA enclosures; the operator's Samsung T7 is one)
     use `UASPStor`. They register under **`Enum\SCSI\Disk&Ven_…&Prod_…`** plus the parent
     **`Enum\USB\VID_…&PID_…\<serial>`**, and never under USBSTOR.
   - **Phones and cameras (MTP/PTP)** register under `Enum\USB` plus **`Enum\SWD\WPDBUSENUM`**.

   With no USBSTOR key the collector emits zero rows. A sub-artifact with zero facts gets no table,
   so the section disappears. `docs/WINDOWS-VM-PROGRESS.md` already records USBSTOR as absent on the
   VM, and that empty result was accepted as "legitimate".
2. **`MountedDevices` is emitted raw.** Each value is decoded to text, but nothing links it to a
   device, and there are no times and no hardware fields.
3. **A latent bug in a neighbouring module.** `EventLogsCollector.Bucket` maps
   `1006 / 2003–2102` under the **`System`** channel. Those IDs are written to
   `Microsoft-Windows-Partition/Diagnostic` and `DriverFrameworks-UserMode/Operational`, and
   neither channel is in the gateway-locked 8-channel Live list. So the approved "Device Events"
   row (`windows-event-logs.md` §5.2) can only ever fire for System 20001. This plan moves
   ownership of those channels to the USB collector (§5) and deletes the dead mapping.

---

## 1. Market research — what tier-1 and open-source tools show, and how

Confidence: **V** = verified this session (source fetched or tree listed). **K** = established
DFIR knowledge, widely documented. **?** = unsure, verify before quoting externally.

| Tool | OS | Fields shown | Sources / method | Conf. |
|---|---|---|---|---|
| **Magnet OUTRIDER** | Win | Device name, serial, vendor/product, first/last connected, drive letter (its "USB Device History" artifact set) | Registry hives on the live host (USBSTOR/MountedDevices/MountPoints2 per our gateway §3), run from the field USB | K (fields), ? (exact source list beyond registry) |
| OUTRIDER | macOS / Linux | macOS: admin scan with Full Disk Access; USB content not documented publicly | — | ? |
| **Magnet AXIOM** | Win | Friendly name, serial, VID/PID, first connected, last connected, last removed, drive letter, volume GUID/name, VSN, user | USBSTOR/USB/SCSI and `Properties {83da6326…}` 0064–0067, setupapi, MountedDevices, MountPoints2, EMDMgmt / Windows Portable Devices, LNK VSN ("Artifact Profile – USB Devices") | K |
| AXIOM | macOS | Connected-device and mounted-volume artifacts, unified-log based | Unified logs (tracev3) when acquired | ? |
| **KAPE + EZ tools** | Win | RECmd batch (`Kroll_Batch`/`DFIRBatch`) emits USBSTOR, USB, SCSI, WPDBUSENUM, MountedDevices, MountPoints2, Portable Devices, EMDMgmt, VolumeInfoCache rows. Registry Explorer has USB bookmarks and plugins. **EvtxECmd** has maps for Partition/Diagnostic 1006, Kernel-PnP 400/410, DriverFrameworks 2003/2100/2102 | Raw-copy the hives and evtx (KAPE target), parse offline. **No per-device correlation**: the examiner joins rows by hand | K; specific plugin names ? |
| **Velociraptor** | all | Current master has **no dedicated built-in USB artifact** (definitions tree listed: only `Windows.Registry.MountPoints2`, which looks for `$` admin shares, and `Linux.Mounts`). USB comes via `Windows.Registry.Hunter` (RECmd-batch-derived rules, 2024), `Windows.KapeFiles.Targets` collection, and EVTX hunts. Exchange: `Windows.Mounted.Mass.Storage` (USBSTOR FriendlyName, HardwareID, key mtime), `Windows.Monitor.USBPlugIn` (live WMI volume-arrival events), `MacOS.System.MountedDiskImages` | VQL over the live registry or raw NTFS | V |
| **FTK / EnCase** | Win | Registry Viewer / Windows Artifact Parser: USBSTOR, MountedDevices, setupapi first-install. Per-device correlation is examiner work | Image-based, offline | K (general), ? (current module names) |
| **USB Detective** | Win | The depth leader. **One row per device** merged from USBSTOR/USB/SCSI/WPD, `Properties` 0064–0067, setupapi, MountedDevices, MountPoints2, EMDMgmt, VolumeInfoCache, Partition/Diagnostic 1006 (VSN from the VBR), Kernel-PnP, DriverFrameworks, LNK/JumpList/ShellBags VSN joins. Adds timestamp-consistency grading and deleted-device detection | Offline hives, evtx and logs | V (via the `usb-forensic` parity doc) |
| **USBDeview** (NirSoft) | Win | Device name/description/type, connected now, drive letter, serial, VID/PID, first install, last plug/unplug, driver | **Live** registry and SetupAPI. Lists every USB device class | K |
| **usbrip** | Linux | Connected time, host, VID, PID, product, manufacturer, serial, port, disconnected time; violations of an authorised-device list | `journalctl` output or `/var/log/syslog*` / `messages*`, parsing kernel `usb` lines | V |
| **mac_apt** | macOS | UNIFIEDLOGS plugin exports tracev3 (native parser, no `log` binary). No USB-specific plugin known | Native tracev3 + uuidtext/dsc | V (unifiedlogs), ? (no USB plugin) |
| **APOLLO** | macOS | knowledgeC/Biome patterns. **No USB module** | SQLite | K |
| **UAC** | Linux/macOS | Collects `/var/log`, the journal, `lsusb`, `system_profiler SPUSBDataType` (live). No parsing | Collection only | K |
| **AutoMacTC** | macOS | Unified-log collection. **No USB module** | — | K |
| **BlackBag / Cellebrite Inspector** | macOS | Unified-log `USBMSC` predicate (attach, VID/PID/serial) | `log show --predicate 'eventMessage contains "USBMSC"'`. Documented for **Sierra–Mojave** only | V |
| **Elcomsoft guide (Feb 2026)** | Win 10/11 | Current best-practice source list: Enum\USB/USBSTOR/WPDBUSENUM, `Properties` **0x64 InstallDate / 0x65 FirstInstallDate / 0x66 LastArrival / 0x67 LastRemoval**, DriverFrameworks 10000/10001/10002/2100/2102, **Storage-ClassPnP 507** (vendor/product/serial), **Partition/Diagnostic 1006** (VBR → VSN at NTFS 0x48 / FAT32 0x43 / exFAT 0x64; cleared by major updates), WPD-MTPClassDriver, setupapi, LNK/JumpList/ShellBags, MountPoints2 | — | V |

**Correction to the brief:** **0x0065** is FirstInstallDate. 0x0064 is InstallDate, which changes
whenever the driver is updated.

**What tier-1 means here.** USB Detective and AXIOM set the bar: **one correlated row per
physical device**, with every source's timestamp kept beside it. KAPE and Velociraptor dump rows
and leave the join to the examiner. ForenSight should correlate, as USB Detective does, but
limited to the Live budget (§6).

---

## 2. Verdict on the macOS unified-log hypothesis

**Partly right, but the log is the wrong source for longevity, and a better persistent source
already exists.**

- **Right:** the unified log does record USB attach/detach with VID/PID/name/serial (IOUSBHost
  family, kernel), plus diskarbitrationd mount events.
- **Right:** it is not permanent. Measured on this Mac (macOS 27.0.1, 26A434):
  - `Persist` is a ~507 MB size-capped ring, and its oldest file is Oct 4, so the retained window
    is **about 3 days**.
  - `Special` holds sparse files back to Sep 18.
  - Info-level messages are not persisted at all.
- **Slow on top of that:** `log show` took **161 s** for 30 days (0 hits) and **224 s** for 4 days
  (5,621 rows, all port/power noise).
- **The `USBMSC Identifier` string is legacy.** BlackBag documents it for Sierra–Mojave, so zero
  hits on macOS 27 proves nothing about whether a device was attached. The attach message format
  on macOS 27 was not observed, because no storage device was attached during the window.
- **The real persistent source is the Finder volume bookmarks**, which hold more than the
  collector reads today. Verified this session: in each `FavoriteVolumes.sfl2/3/4` bookmark,
  **TOC id `0x1` describes the target volume**:

  | Key | Field | T7 value |
  |---|---|---|
  | `0x2002` | path | `/Volumes/T7` |
  | `0x2010` | name | `T7` |
  | `0x2011` | volume UUID | `59A0C2DA-43FE-367B-9737-750EBF32CDAA` |
  | `0x2012` | size | 500,088,569,856 B |
  | `0x2013` | volume creation date | 1970 (exFAT has none) |
  | `0x2020` | NSURL volume flags | `0x101` |

  - Flag values: `0x101` = local + external. `0x81` = internal (Macintosh HD). `0x269` = disk
    image + removable + ejectable + read-only.
  - **TOC id `0xF000` describes the boot volume the bookmark resolved through.** A decoder that
    merges TOCs attributes Macintosh HD's UUID and size to the T7. That is a fabrication trap, and
    this session's first decode fell into it. Read volume fields from TOC `0x1` only.
  - `ApplicationRecentDocuments/*.sfl4` bookmarks to files on `/Volumes/T7/…` (VLC, the screen
    recorder) carry the same TOC-1 volume UUID. That gives **"files opened from this device"** and
    the user who opened them.
- **What macOS keeps nowhere persistently** is the hardware serial/VID/PID and connect timestamps
  of a device that is no longer attached. Those exist only:
  - while the device is attached (`system_profiler`), or
  - inside the ~3-day log window, or
  - as approximate mount dates in FSEvents (Lab, root).

  **This is a disclosed ceiling, not a defect.**

**Hybrid decision for macOS:**
- **Persistent record:** bookmark volume identity. Live tier, no spawn.
- **Hardware fields:** the live snapshot, joined to the persistent row by volume UUID.
- **Approximate mount times:** FSEvents Mount/Unmount records (Lab).
- **Unified log:** **declined for now** (measured: ~3-day window, 160–220 s, message format
  unobserved). Revisit only if a native tracev3 reader is ever built for another reason.

---

## 3. Target per-device schema (same keys on every OS)

Keys are snake_case. The report renders `_` as a space (`data.js`), so the keys below become the
plain-language headers. A key with no value on an OS is **omitted**, not emitted as null, so
mostly-empty columns prune themselves (§4C). `Severity = null` always.

| Key (rendered header) | Windows source | macOS source | Linux source |
|---|---|---|---|
| `device_name` | `FriendlyName` (USB/SCSI/USBSTOR), else `DeviceDesc` | volume name (persistent) or `_name` (attached) | kernel `Product:` line |
| `vendor` | `Mfg` / `Ven_` / 1006 `Manufacturer` | `manufacturer` (attached) | kernel `Manufacturer:` |
| `product` | `Prod_` / 1006 `Model` | `_name` (attached) | kernel `Product:` |
| `vendor_id` / `product_id` | `Enum\USB\VID_xxxx&PID_yyyy` | `vendor_id`/`product_id` (attached) | `idVendor=` / `idProduct=` |
| `revision` | `Rev_` | `bcd_device` (attached) | `bcdDevice=` |
| `serial_number` | `Enum\USB` instance key / USBSTOR instance (strip `&0`) / 1006 `SerialNumber` | `serial_num` (attached only) | `SerialNumber:` |
| `serial_is_unique` | `no` when the instance id's 2nd char is `&` (Windows synthesised it) | — | `no` when no `SerialNumber:` line |
| `device_type` | Service → `Mass storage (USB)` / `Mass storage (UAS)` / `Phone or camera (MTP/PTP)` / `Other USB` | `External volume` / `Mass storage` / `Other USB` | driver bind → `Mass storage (USB)` / `(UAS)` / `Other USB` |
| `first_connected` | `Properties` **0065**, else earliest setupapi `Device Install` section, else earliest 1006 | earliest FSEvents mount (Lab, approx) | earliest kernel `new … USB device` line |
| `last_connected` | **0066**, cross-checked against the latest 1006 / Kernel-PnP 400 | latest FSEvents mount (Lab, approx); `attached now` if attached | latest kernel connect line |
| `last_removed` | **0067**, cross-checked against the latest 1006 disconnect / DriverFrameworks 2102 | latest FSEvents unmount (Lab, approx) | latest `USB disconnect` line |
| `connection_count` / `connect_times` | count and list (cap 50) of 1006 + Kernel-PnP 400 within retention | — | count and list (cap 50) of kernel connects within retention |
| `attached_now` | `unknown` (offline-safe) | `yes` from the snapshot, else `no` | `yes` from sysfs, else `no` |
| `mount_point` | drive letter from MountedDevices `\DosDevices\X:` (flag "current mapping, may be stale") | `/Volumes/<name>` | udisks `Mounted /dev/sdX1 at <path>` |
| `volume_name` | `SWD\WPDBUSENUM` FriendlyName, Portable Devices FriendlyName, VolumeInfoCache, EMDMgmt | bookmark `0x2010` | mount path leaf (`/media/<user>/<LABEL>`) |
| `volume_guid` | `\??\Volume{GUID}` (MountedDevices) | bookmark `0x2011` | `EXT4-fs (sdX1): mounted filesystem <uuid>` (ext only) |
| `volume_serial` | 1006 VBR (NTFS 0x48 / FAT32 0x43 / exFAT 0x64) → `XXXX-XXXX`; EMDMgmt fallback | — | — |
| `filesystem` | from the 1006 VBR OEM id | attached: `SPStorageDataType.file_system` | kernel fs mount line (`EXT4-fs`, `FAT-fs`, `exfat`) |
| `capacity` | 1006 `Capacity` | bookmark `0x2012` | `sd … [sdX] N 512-byte logical blocks: (X GB/…)` |
| `volume_created` | — | bookmark `0x2013` (omit when 1970) | — |
| `users` | NTUSER `MountPoints2\{GUID}` per profile (key LastWrite ≈ that user's last mount) | the user whose `.sfl*` holds the bookmark (+ `0xC011`) | udisks `on behalf of uid N` → passwd name |
| `is_examiner_media` | `yes` when the serial matches the licence USB (`DeviceFingerprint` serial reader) | same | same |
| `sources` | `; `-joined list of every artefact that contributed | same | same |
| `evidence` | one plain-language sentence, including which times are proxies | same | same |
| `raw_records` | bounded (cap 20) original key paths / event ids / log lines, so 100% of the evidentiary record survives (§2c) | same | same |

Delete the old keys `last_seen_utc`, `device_kind` and `device_class`, which are superseded. Any
**cross-module** column (`files_opened_from_it`) comes in Phase 2 (§5.4).

---

## 4. Hybrid design per OS

### 4.1 Windows — one row per physical device, joined on **ContainerID**

**Correlation key.**
- `ContainerID` is written on every devnode of one physical device: the `Enum\USB` parent, its
  `&MI_xx` interface children, the `Enum\USBSTOR` or `Enum\SCSI` disk, and the
  `SWD\WPDBUSENUM` volume. Group on it.
- **Fallback keys:**
  1. `ParentIdPrefix` (USB → USBSTOR on older builds)
  2. the serial embedded in `STORAGE\Volume` / `WPDBUSENUM` key names
     (`_??_USBSTOR#Disk&Ven…#<serial>&0#{53f56307…}`)
  3. VID/PID/serial

**Sources, all Live** (each is already readable through `WindowsHiveAccess`):

| Hive / file | What it gives |
|---|---|
| SYSTEM `Enum\USB`, `Enum\USBSTOR`, `Enum\SCSI`, `Enum\SWD\WPDBUSENUM`, `Enum\STORAGE\Volume` | identity, Service, Capabilities, ContainerID, FriendlyName, `Properties\{83da6326-97a6-4088-9453-a1923f573b29}\0064–0067` (FILETIME in the raw value) |
| SYSTEM `MountedDevices` | drive letter ↔ volume GUID ↔ device path / GPT `DMIO:ID:` partition GUID / MBR signature+offset |
| SOFTWARE `Microsoft\Windows Portable Devices\Devices`, `Windows NT\CurrentVersion\EMDMgmt`, `Windows Search\VolumeInfoCache` | label, VSN (EMDMgmt is usually absent on SSD-boot systems; disclose that) |
| every NTUSER `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2` | users |
| `winevt\Logs\Microsoft-Windows-Partition%4Diagnostic.evtx` (1006) | every connect/disconnect, serial, capacity, MBR/GPT/VBR → VSN, filesystem |
| `Microsoft-Windows-Kernel-PnP%4Configuration.evtx` (400/410/420) | connect times by instance id |
| `inf\setupapi.dev.log` | first install; the only trace of a device whose Enum key was wiped (USBOblivion) |

**Join rules for MountedDevices.**
- A device-path value links directly.
- A GPT/MBR value links when its partition GUID or disk signature matches a 1006 record's
  partition table. That is the only route for USB **hard disks**.
- Unmatched values are internal disks. Drop them, with a disclosed count.

The separate **"Mounted Devices" sub-artifact is retired**. Its removable entries fold into the
device row (`mount_point`, `volume_guid`), and `DecodeMountedDeviceValue` stays.

**Hard-exclude, with disclosed counts per reason.** All of these are native OS signals:
- root hubs and hubs (Service `usbhub`/`USBHUB3`)
- HID (`HidUsb`/`kbdhid`/`mouhid`)
- Bluetooth radios (`BTHUSB`)
- webcams/audio (`usbvideo`/`usbaudio*`)
- **internal devices** (ContainerID `{00000000-0000-0000-ffff-ffffffffffff}`, the "integrated into
  this PC" container)
- `&MI_xx` interface children (merged into the parent)
- VM virtual hardware that falls into the classes above

**Keep:** mass storage, MTP/PTP, and anything unclassified, so that unknown is kept rather than
silently dropped.

**Aggregation (§2c).** One row per ContainerID. Each 1006 / 400 / setupapi record becomes one entry
in `connect_times` and `raw_records`, never its own row.

### 4.2 macOS — persistent bookmark volumes + live hardware, joined on **volume UUID**

1. **Extend `AppleBookmark`** with `TryReadVolume(blob)`. It reads **TOC id 0x1 only**: keys
   0x2002/0x2005/0x2010/0x2011/0x2012/0x2013/0x2020, plus 0xC011/0xC012 from whichever TOC carries
   them.
   - Decode the 0x2020 flags, and only trust bits set in the second uint64 (the valid mask):
     `0x1` local, `0x8` read-only, `0x20` ejectable, `0x40` removable, `0x80` internal,
     `0x100` external, `0x200` disk image.
   - A test must pin the TOC-0xF000 trap with a real two-TOC blob.
2. **Classify by native flags.** This replaces the `SPStorageDataType` internal-mount lookup and
   the path-prefix guess:
   - disk image (`0x200`) → hard-exclude, counted
   - internal (`0x80`) → hard-exclude, counted
   - not local (no `0x1`) → network share, which belongs to Mapped Network Drives; exclude, counted
   - keep external or removable volumes
3. **One row per volume UUID**, deduplicated across `.sfl2/.sfl3/.sfl4` and across users.
   `users` is the union. Volume name is the fallback key when no UUID is present.
4. **Live hardware.** Keep the two `system_profiler` calls already made: `SPUSBDataType` plus
   `SPStorageDataType` (already spawned for the internal-mount map).
   - Join them on `bsd_name` to give an attached device its `volume_guid`, `filesystem`,
     `capacity` and `mount_point`.
   - Then join to the persistent row on **volume UUID**, so a currently-attached device's row
     gains VID/PID/serial and `attached_now=yes`.
   - Attached non-storage USB keeps today's class exclusion.
5. **Lab enrichment (Phase 2, §5.4):** FSEvents `Mount 0x02000000` / `Unmount 0x04000000` records
   on path `Volumes/<name>` give approximate first/last mount times.
6. **Declined, with a footprint note:**
   - unified log (§2)
   - `FXDesktopVolumePositions` (only covers volumes shown on the Desktop; name + creation date,
     which the bookmark already has)
   - Time Machine plist (holds only `PreferencesVersion` here; revisit when a host has destinations)
   - host Spotlight (an external volume's `VolumeConfiguration.plist` lives on that volume)

### 4.3 Linux — kernel log history + udisks attribution, joined on **(VID, PID, serial)**

1. **Sources.**
   - **journald**, read natively with `JournaldParser` and a `JournalMatch`:
     `_TRANSPORT=kernel` entries whose message starts with `usb `, `usb-storage`, `uas`, `scsi`,
     `sd ` or an fs-mount prefix, plus `SYSLOG_IDENTIFIER=udisksd` `Mounted`/`Unmounted` lines.
   - **Text logs:** `/var/log/kern.log*`, `syslog*` and `messages*` (including `.N.gz` via stdlib
     `GZipStream`), read **only for time ranges older than the earliest journald entry**. That
     dedupes journald and rsyslog copies by construction.
2. **State machine per (boot, bus-port).**
   - Start: `new … USB device number N` → `New USB device found, idVendor=, idProduct=,
     bcdDevice=` → `Product:` / `Manufacturer:` / `SerialNumber:`.
   - Driver bind: `usb-storage` / `uas` / `hub` / `input:` / `uvcvideo` / `btusb`.
   - Link to the disk: `scsi hostH` → `sd H:0:0:0: [sdX] … logical blocks (… GB)`.
   - Mount: udisks `Mounted /dev/sdX1 at P on behalf of uid U` → fs line.
   - End: `USB disconnect, device number N`.
3. **One row per (VID, PID, serial).** When there is no serial, use (VID, PID, product) with
   `serial_is_unique=no`. Every connect becomes an entry in `connect_times`/`raw_records`. The
   sysfs snapshot joins on the same key and sets `attached_now`.
4. **Hard-exclude, counted:**
   - root hubs (`idVendor=1d6b`) and `USB hub found`
   - HID / webcam / Bluetooth by driver bind
   - unknown class is **kept**, the same rule as today's sysfs path
5. **`LinuxLogTargets` is unchanged.** Kernel lines stay hard-excluded from the Lab journald and
   syslog rows. This collector carves only the USB lines, for its own derived row. udisksd lines
   also appear as raw Lab log rows; disclose that, since a raw line and a synthesised device row
   are different artefacts.
6. **Retention, disclosed per host:**
   - a volatile journal (no `/var/log/journal`) means "since boot only"
   - persistent journald is size-capped (default 10% of the filesystem, max 4 GB)
   - Debian/Ubuntu `kern.log` rotates weekly × 4

---

## 5. Placement — who owns what (one artifact = one module)

| Concern | Owner | Note |
|---|---|---|
| Windows device rows | **`crossplatform.osmetrics`** (OS Artifacts, same module as macOS/Linux; amended 2026-10-07 by operator) → `UsbRegistryCollector` called from `WindowsOsMetricsCollector` (reuses its raw reader and shared hive-parse cache; removed from `windows.artifacts`) | Now also reads Partition/Diagnostic and Kernel-PnP/Configuration evtx, plus setupapi. **No other module reads these channels.** `windows.eventlogs` Live never had them, and Lab drops them via `IsHighValueRecord`, so there is no double count. Add a comment in `EventLogChannels` naming the USB collector as owner; delete the dead `1006/2003–2102` System mapping. Add an amendment note to `windows-event-logs.md` §5.2 (the Device Events row → System 20001 only; the USB channels moved). |
| macOS device rows | `MacOsMetricsCollector` (Gateway #1; spawn allowed and already used) | `MacRecentItemsCollector` keeps excluding FavoriteVolumes (already does). |
| Linux device rows | `LinuxOsMetricsCollector` (Gateway #1; file reads only, no spawn) | Reuses `JournaldParser` / `LinuxTextLogReader`. Kernel carve disclosed. |
| §5.4 Phase 2 cross-module enrichment | a new step in `AnalysisPostPass` (`UsbActivityEnricher`), **adds columns only** (precedent: `FrequencyStacker`), never scores | Joins: Windows LNK/JumpList `volume_serial_number` → `volume_serial` (same module, but the lanes are parallel, so do it post-pass). macOS RecentItems bookmark volume UUID → `volume_guid`. macOS FSEvents `Volumes/<name>` Mount/Unmount → approximate times. Linux XBEL `file:///media/<user>/<label>/…` → `mount_point`. Adds `files_opened_from_it` (count + first 10 paths) and widens `users`. |

**Correlation lives in the collector** for every source the collector itself reads, because that is
one pass, one module, with keys present at parse time. Only joins **across modules** go to the
post-pass. Collectors keep `Severity = null`.

---

## 6. Footprint and speed budget (Live Triage)

| OS | Added cost | Footprint |
|---|---|---|
| Windows | SYSTEM/SOFTWARE/NTUSER are already opened by sibling tiers. Partition/Diagnostic is ~1–20 MB, Kernel-PnP ~1 MB, setupapi a few MB, capped at 64 MB. **Target < 2 s** | Raw-volume reads, no new process. **Disclose:** running ForenSight from USB writes that stick into these very keys and logs; the row is flagged `is_examiner_media=yes` rather than hidden |
| macOS | Bookmark decode (ms). **No new process.** Uses the `system_profiler` calls already made | Unchanged. `log show` stays out (161–224 s measured) |
| Linux | journald files read once with a field match, **newest first, capped at 1 GB and 20 s**, disclosed when hit. gz text logs capped at 256 MB total | File reads only |

---

## 7. Build steps (each sized for one collector-dev task; tests on synthetic fixtures; then the Real-Host Gate)

### Windows (W-USB)

1. **Device inventory.**
   - Walk `Enum\USB`, `USBSTOR`, `SCSI`, `SWD\WPDBUSENUM` and `STORAGE\Volume`, and group by
     ContainerID (with the §4.1 fallbacks).
   - Decode Service/Capabilities into `device_type` and the exclusions.
   - Read `Properties\{83da6326…}\0064–0067` FILETIMEs from the raw value bytes.
   - Emit the §3 schema; retire the `Mounted Devices` sub-artifact.
   - Tests: a synthetic hive with one USBSTOR stick, one UAS SSD (SCSI-only), one MTP phone, one
     hub, one internal webcam, and one composite device.
2. **MountedDevices / MountPoints2 / SOFTWARE joins.** Device-path, GPT `DMIO:ID:` and MBR
   decoders; per-user MountPoints2; Portable Devices, EMDMgmt and VolumeInfoCache labels.
3. **Event sources.**
   - Partition/Diagnostic 1006: serial, capacity, partition table, VBR → VSN + filesystem;
     disconnect detection.
   - Kernel-PnP 400/410/420.
   - setupapi `>>> [Device Install … USB…]` sections.
   - Delete the dead System `1006/2003–2102` bucket; add the `EventLogChannels` owner comment and
     the gateway amendment note.
4. **`is_examiner_media`**, via the existing licensing serial reader (read-only).
5. **Real-host verification:**
   - Windows VM via `tools/vm-seed/verify-windows-module.sh` with a **real USB stick passed
     through** (manual step; the VHDX proxy cannot fake an Enum\USB device).
   - **And** the operator's Windows laptop, which has real UAS/MTP history.
   - Paste the counts; prove a SCSI-only (UAS) device produces a row.
   - Log the result in `WINDOWS-VM-PROGRESS.md`.

### macOS (M-USB)

1. **`AppleBookmark.TryReadVolume`** (TOC 0x1 only, flags plus valid mask). Unit tests use real
   blob bytes copied from a synthetic bookmark, including a two-TOC fixture asserting that the
   boot volume's UUID is **never** returned.
2. **Rewrite `CollectRemovableVolumeHistory`** on the flags: one row per UUID, user union, and the
   §3 keys. Drop the `ReadInternalMountsAsync` dependency for history rows (keep `SPStorageDataType`
   for attached enrichment). Update the footprint text.
3. **Join the attached snapshot** (`SPUSBDataType` ↔ `SPStorageDataType` by `bsd_name` ↔ the
   persistent row by volume UUID).
4. **Real-host verification on this Mac.** Expected results:
   - a T7 row with UUID `59A0C2DA-43FE-367B-9737-750EBF32CDAA`, capacity 500,088,569,856,
     `External`, user `priyanshu`
   - rows for `New Volume` / `Sample` / `Untitled` / `ITS ME` if their flags say external
   - the disk-image suppression count matching the `0x269` entries

   Then attach the T7 and re-run: the same single row must gain serial/VID/PID and
   `attached_now=yes`.

### Linux (L-USB)

1. **Kernel/udisks carve** from journald (`JournalMatch`) plus older text and gz logs, with the
   time-range dedupe and the §6 budget.
2. **State machine and per-device aggregation**, with hub/HID/root-hub exclusion counts and the
   sysfs join. Tests use synthetic journal text for a stick, a UAS SSD, a hub, a keyboard, a device
   without a serial, and two connects of the same stick.
3. **Real-host verification** on the Linux VM via `tools/vm-seed/verify-linux-module.sh`, with a
   USB stick passed through: connect, mount in GNOME, unmount, remove, reconnect.
   - Expect **one** row with `connection_count=2`, VID/PID/serial, `/media/<user>/<label>`, and
     the uid resolved to a name.
   - Also run once with a volatile journal to see the "since boot" disclosure.
   - Log the result in `LINUX-VM-PROGRESS.md`.
   - Update `MODULE-INTELLIGENCE-PASS.md` row "OS metrics — remaining sub-artifacts".

### Phase 2 (after all three pass the gate)

- `UsbActivityEnricher` in `AnalysisPostPass` (§5). Verify on each host that
  `files_opened_from_it` is non-zero for a device a file was opened from (this Mac: VLC/T7).

### Order

W-USB 1→3 first (the operator-visible breakage), then M-USB (the cheapest win, data already on
disk), then L-USB, then Phase 2.
