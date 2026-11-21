# 1 — Installation

ForenSight ships as a **per-OS self-contained single-file binary**. There is no runtime to install
on the target and no universal binary that detects its platform at launch. The examiner carries the build for
the OS under examination.

---

## 1.1 Supported platforms

| Runtime ID | Target |
|---|---|
| `win-x64` | Windows 10 / 11 / Server 2016+ |
| `osx-arm64` | macOS 11 Big Sur or later, Apple Silicon |
| `osx-x64` | macOS 11 Big Sur or later, Intel |
| `linux-x64` | glibc-based distributions, kernel 4.15+ |

Build only the runtimes that will be deployed. A `win-x64` binary is inert on macOS by design and is not a fallback.

---

## 1.2 Building from source

**Prerequisites:** .NET 8 SDK or later; Node.js 18+ (only to rebuild the report template).

```bash
git clone <repository-url>
cd ForenSight
dotnet build ForenSight.sln -c Release
```

Publish a deployable single-file binary:

```bash
dotnet publish src/ForenSight.Cli -c Release -r osx-arm64 \
  --self-contained true /p:PublishSingleFile=true -o ./publish/osx-arm64

dotnet publish src/ForenSight.Cli -c Release -r win-x64 \
  --self-contained true /p:PublishSingleFile=true -o ./publish/win-x64

dotnet publish src/ForenSight.Cli -c Release -r linux-x64 \
  --self-contained true /p:PublishSingleFile=true -o ./publish/linux-x64
```

The GUI (`src/ForenSight.Gui`) publishes the same way.

---

## 1.3 Preparing the tool medium

ForenSight runs **from removable media**: a USB stick or external SSD carried to the
scene. The licence binds to that medium's storage-controller serial, so the layout matters.

```
<TOOL MEDIUM ROOT>/
├── triage                          the binary (forensight.exe on Windows)
├── license.forensight              the signed, host-bound licence
└── sidecar/                        everything the analysers read
    ├── keywords/                   *.txt — one term per line
    ├── keywords-regex/             *.txt — one pattern per line
    ├── hashsets/
    │   ├── known-bad/              *.txt or *.hashidx
    │   └── known-good/             *.txt or *.hashidx
    ├── yara/                       the yara-x binary
    ├── yara-rules/                 rules.yar  ← this exact filename
    ├── encryption/                 encryptor dictionary + thresholds
    ├── ioc/                        C2 IPs, domains, filename patterns
    ├── acquirers/                  vendored RAM acquirers + signed manifest
    ├── oui/                        oui.csv — MAC vendor lookup
    └── templates/                  triage_profile.json — scan-template override
```

`--sidecar <path>` points at this tree. It defaults to the binary's own directory, which suits a binary at the medium root.

**Every sidecar folder is optional.** A missing folder disables that tier and the Scan Activity Log records the
skip. It is never an error. See [07 — Sidecar provisioning](07-sidecar-provisioning.md).

---

## 1.4 Platform preparation

### Windows

Run **as Administrator** for raw-volume artifacts: `$MFT`, `$UsnJrnl`, deleted-file recovery,
registry hive files, RAM capture. Without elevation, those modules record the limitation and return no artifacts.
The run does not fail.

> **Scan Activity Log note.** On Windows, running the executable creates a Prefetch entry and may
> add a `USBSTOR` entry for the tool medium itself. Neither can be avoided. Every
> report's Scan Activity Log records both.

### macOS

Two different permissions apply, and they are not interchangeable:

| Needed for | Grant |
|---|---|
| Safari artifacts, `TCC.db`, `knowledgeC.db`, other users' folders, `~/Library/Mail` | **Full Disk Access** |
| FSEvents (`/System/Volumes/Data/.fseventsd`), raw device reads, RAM state | **root** |

**Full Disk Access** — System Settings → Privacy & Security → Full Disk Access → **+** → add the
terminal or IDE that launches ForenSight → toggle on → **quit and reopen that application completely**. The
permission applies only to a freshly launched process.

**Full Disk Access does not grant root.** `/System/Volumes/Data/.fseventsd` is mode `700` owned by
`root:wheel`; FDA provides TCC exemptions, not POSIX overrides. FSEvents needs `sudo`.

Verify that Full Disk Access is active before scanning:

```bash
ls ~/Library/Safari/History.db   # readable: Full Disk Access is active in this process
```

### Linux

Run as **root** for `/var/log/audit`, raw block devices, other users' home directories and LiME
module loading. Unprivileged runs collect what is world-readable and record the rest as not read.

---

## 1.5 Verifying the installation

```bash
triage list-modules
```

Prints the host OS and every module the registry exposes for it. Modules for other operating systems
are absent: the registry filters by detected host OS, and
the interface never hardcodes an OS check.

```bash
triage license status --license ./license.forensight
```

Prints the host fingerprint, licence validity, tier, expiry and entitled module list. A scan
refuses to run without a valid licence. There is no free tier.
