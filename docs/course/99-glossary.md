# Glossary

Every technical term from the course, A to Z. The chapter numbers link to where it is explained in depth.


## 0-9

| Term | Meaning | Chapters |
|---|---|---|
| 4Kn / 512e | Drives with native 4 KiB sectors / 4 KiB drives emulating 512 | [03](03-windows-internals-ntfs-registry.md) |

## A

| Term | Meaning | Chapters |
|---|---|---|
| ACPO principles | UK police guidance: don't change data, be competent to explain, keep an audit trail, the officer in charge is responsible | [01](01-the-problem-digital-forensics-triage.md), [11](11-forensic-integrity-and-security.md) |
| Ad-hoc signature | A code signature with no identity (`codesign -s -`) | [14](14-build-packaging-release.md) |
| ADR | Architecture decision record: a written decision with options and reasons | [01](01-the-problem-digital-forensics-triage.md), [15](15-process-and-ai-agents.md) |
| AEAD / AES-256-GCM | Encryption that also detects tampering: the wrong key means failure, not garbage | [13](13-licensing-and-cryptography.md) |
| Agent brief | A paste-ready prompt to relaunch an agent | [15](15-process-and-ai-agents.md) |
| Aggregation (§2c) | Merge sub-records of one act into one row | [05](05-signal-vs-noise.md) |
| Alert fatigue | People stop reading flags when most are false | [05](05-signal-vs-noise.md) |
| Allowlist / denylist | Collect only listed / collect all but listed | [05](05-signal-vs-noise.md), [13](13-licensing-and-cryptography.md) |
| Amcache | Program inventory hive with SHA-1s | [03](03-windows-internals-ntfs-registry.md) |
| Amdahl's law | Speedup is capped by the serial fraction: `1/((1−p)+p/N)` | [09](09-performance-engineering.md) |
| AMSI probe file | `__PSScriptPolicyTest_*.ps1/.psm1` files PowerShell creates and deletes at startup | [11](11-forensic-integrity-and-security.md) |
| Analyzer | Code that reads facts and emits scored findings, never touches the target | [00](00-orientation.md), [06](06-analyzers-pii-hashes-yara.md) |
| Annotated tag | A git tag object with author, date and message | [14](14-build-packaging-release.md) |
| APFS container / volume | A partition-level pool of space / a filesystem inside it | [04](04-macos-linux-internals.md) |
| Argument injection | Untrusted text parsed as an *option* by the child program | [11](11-forensic-integrity-and-security.md) |
| `async`/`await` | Compiler-built state machine that resumes after awaited work completes | [10](10-concurrency-and-correctness.md) |
| atime | Last-access timestamp; a plain read can update it | [04](04-macos-linux-internals.md), [11](11-forensic-integrity-and-security.md) |
| atime / mtime / ctime | Access / modify / metadata-change timestamps | [01](01-the-problem-digital-forensics-triage.md) |
| Attribute | Typed piece of a FILE record (name, times, data, index) | [03](03-windows-internals-ntfs-registry.md) |
| `$ATTRIBUTE_LIST` | Index of a file's attributes across extension records | [03](03-windows-internals-ntfs-registry.md) |
| auditd / `msg=audit(t:serial)` | Kernel audit log / record correlation stamp | [04](04-macos-linux-internals.md) |
| `auid` / login uid | The human who logged in, kept through sudo | [04](04-macos-linux-internals.md) |
| Authenticode | Windows code signing with a CA-issued certificate | [14](14-build-packaging-release.md) |
| Avalonia | Cross-platform .NET UI framework that draws with Skia | [08](08-desktop-gui-avalonia.md) |

## B

| Term | Meaning | Chapters |
|---|---|---|
| Backtracking | The engine retrying earlier choices after a failure | [06](06-analyzers-pii-hashes-yara.md) |
| BAM | Per-SID last-execution times | [03](03-windows-internals-ntfs-registry.md) |
| Baseline | A preserved real measurement that plans are compared against | [15](15-process-and-ai-agents.md) |
| Base rate | How common the thing you look for is | [05](05-signal-vs-noise.md) |
| `beforeprint` | Event fired before printing; lets JS finish the document | [07](07-report-frontend.md) |
| `$BITMAP:$I30` | One bit per INDX block: live or free | [03](03-windows-internals-ntfs-registry.md) |
| `--blame-hang` | `dotnet test` option that dumps and names a hung test | [12](12-testing-and-verification.md) |
| Bloom filter | Bit array answering "definitely not" or "maybe" | [06](06-analyzers-pii-hashes-yara.md) |
| `BlurEffect` | Avalonia effect that blurs an element's own content | [08](08-desktop-gui-avalonia.md) |
| Bounded wait | A wait with a timeout, so a regression fails instead of hanging | [10](10-concurrency-and-correctness.md) |
| `BufferedStream` | Wrapper that reads a big block from an inner stream and serves small reads from memory | [09](09-performance-engineering.md) |
| Bulkhead / fault isolation | Contain a failure to the smallest unit | [02](02-architecture.md) |
| Bundler | Tool that follows imports and produces a small set of output files | [07](07-report-frontend.md) |

## C

| Term | Meaning | Chapters |
|---|---|---|
| `CancellationTokenSource` | The object you cancel; issues tokens | [10](10-concurrency-and-correctness.md) |
| `CAP_FOWNER` | Capability to bypass file-owner checks | [04](04-macos-linux-internals.md) |
| CAS loop | Retry loop using `CompareExchange` for custom atomic ops | [10](10-concurrency-and-correctness.md) |
| Catastrophic backtracking / ReDoS | Exponential retries on crafted input; a DoS | [06](06-analyzers-pii-hashes-yara.md) |
| Cell (nk/vk) | Registry record for a key / a value | [03](03-windows-internals-ntfs-registry.md) |
| CFTT | NIST's forensic tool-testing programme | [01](01-the-problem-digital-forensics-triage.md) |
| Chain of custody | Documented history of who held the evidence and how | [01](01-the-problem-digital-forensics-triage.md) |
| Check digit / checksum | Redundancy that detects errors | [06](06-analyzers-pii-hashes-yara.md) |
| Class fixture | One object shared by every test in a class (`IClassFixture<T>`) | [12](12-testing-and-verification.md) |
| Classify-then-drop | Stamp `noise_class`, remove later | [05](05-signal-vs-noise.md) |
| Cluster | NTFS allocation unit (here 4 KiB), a whole number of sectors | [03](03-windows-internals-ntfs-registry.md), [09](09-performance-engineering.md) |
| Collection | A group of test classes that never run in parallel with each other | [12](12-testing-and-verification.md) |
| Collector | Code that reads the target and emits facts, never scores | [00](00-orientation.md) |
| `com.apple.quarantine` | Download-provenance extended attribute | [04](04-macos-linux-internals.md) |
| Command injection (CWE-78) | Untrusted text becoming part of a shell command | [11](11-forensic-integrity-and-security.md) |
| Composition root | The one place a program wires its parts together | [00](00-orientation.md), [02](02-architecture.md) |
| `ConcurrentDictionary` | Thread-safe map; `GetOrAdd` factory may run more than once | [10](10-concurrency-and-correctness.md) |
| `ConcurrentQueue` | Lock-free FIFO | [10](10-concurrency-and-correctness.md) |
| Controller serial | The hardware serial reported by the storage device's firmware | [13](13-licensing-and-cryptography.md) |
| Criterion | Where you set the "yes" threshold | [05](05-signal-vs-noise.md) |
| `CriticalFde` / `CriticalIoc` | Two Critical classes: unlocked encryption / live compromise | [06](06-analyzers-pii-hashes-yara.md) |
| Critical path | The longest chain of work that must happen in order; sets the minimum finish time | [09](09-performance-engineering.md) |
| Critical section | Code only one thread may run at a time | [10](10-concurrency-and-correctness.md) |
| CSS target | The browsers the minifier assumes; controls prefixing | [07](07-report-frontend.md) |
| CSV injection | Spreadsheet formulas smuggled in data fields | [07](07-report-frontend.md), [13](13-licensing-and-cryptography.md) |

## D

| Term | Meaning | Chapters |
|---|---|---|
| DASD | Direct access storage device — Microsoft's name for that handle | [03](03-windows-internals-ntfs-registry.md) |
| Data binding | Declarative link from a control property to a view-model property | [08](08-desktop-gui-avalonia.md) |
| Data island | Non-executing `<script type="application/json">` holding data | [02](02-architecture.md), [07](07-report-frontend.md) |
| Data race | Unsynchronised concurrent access with at least one write | [10](10-concurrency-and-correctness.md) |
| Data run | A contiguous extent of clusters belonging to an attribute | [03](03-windows-internals-ntfs-registry.md), [09](09-performance-engineering.md) |
| `DataTemplate` | "Show objects of type X with view Y" | [08](08-desktop-gui-avalonia.md) |
| Daubert standard | US test for admitting expert evidence: tested, peer-reviewed, known error rate, standards, acceptance | [11](11-forensic-integrity-and-security.md) |
| Dead-box | Examining a powered-off machine's disk image | [01](01-the-problem-digital-forensics-triage.md) |
| `DecompressionStream` | Built-in browser API to un-gzip a stream | [07](07-report-frontend.md) |
| Default interface member | Interface method with a body; implementers may override | [02](02-architecture.md) |
| Defect | Wrong data (a parser or logic bug) | [05](05-signal-vs-noise.md) |
| Degree of parallelism | How many workers run at once | [09](09-performance-engineering.md) |
| Delegate | C# typed function reference | [02](02-architecture.md) |
| Dependency rule | Source dependencies point one way, toward stable abstractions | [02](02-architecture.md) |
| Desktop entry | `.desktop` launcher file | [04](04-macos-linux-internals.md) |
| Detached signature | A signature stored beside, not inside, the data it signs | [13](13-licensing-and-cryptography.md) |
| Determinism | Same input → byte-identical output, whatever the scheduling | [10](10-concurrency-and-correctness.md), [15](15-process-and-ai-agents.md) |
| Deterministic nonce | The per-signature secret derived from a hash, not an RNG, so it cannot repeat by accident | [13](13-licensing-and-cryptography.md) |
| Digital forensics | Recovering and interpreting digital evidence defensibly | [01](01-the-problem-digital-forensics-triage.md) |
| Digital signature | Proof, checkable with a public key, that the private-key holder approved exact bytes | [13](13-licensing-and-cryptography.md) |
| Directory.Build.props/.targets | MSBuild files auto-imported by every project below | [14](14-build-packaging-release.md) |
| Directory entry (dirent) / `rec_len` | Name→inode record / distance to next | [04](04-macos-linux-internals.md) |
| `DispatcherTimer` | Timer whose ticks run on the UI thread | [08](08-desktop-gui-avalonia.md) |
| DLS1/2/3 | FSEvents page format versions (`1SLD`…`3SLD`) | [04](04-macos-linux-internals.md) |
| dmgbuild | A Python tool that builds DMGs without driving Finder | [14](14-build-packaging-release.md) |
| Double hashing | Simulate k hash functions from two | [06](06-analyzers-pii-hashes-yara.md) |
| d′ (sensitivity) | How well a feature separates signal from noise | [05](05-signal-vs-noise.md) |
| `dtime` | ext4 deletion time | [04](04-macos-linux-internals.md) |

## E

| Term | Meaning | Chapters |
|---|---|---|
| Ed25519 | A fast elliptic-curve signature scheme (RFC 8032): 32-byte keys, 64-byte signatures | [13](13-licensing-and-cryptography.md) |
| Elevated | Running with administrator/root rights | [00](00-orientation.md) |
| Endianness | Byte order of multi-byte numbers | [14](14-build-packaging-release.md) |
| Ephemeral store | Working data kept only in memory or temp for the run, wiped on exit | [00](00-orientation.md), [02](02-architecture.md), [11](11-forensic-integrity-and-security.md) |
| Equivalence (differential) test | Fast path and reference path must produce identical output | [12](12-testing-and-verification.md) |
| Evidence of execution | Artifacts proving a program ran | [01](01-the-problem-digital-forensics-triage.md) |
| Evidentiary floor | Findings get the budget first | [07](07-report-frontend.md) |
| EVTX / BinXML | Event log file format / its binary XML encoding | [03](03-windows-internals-ntfs-registry.md) |
| Exception filter | `catch … when (cond)`: choose which exceptions to handle | [10](10-concurrency-and-correctness.md) |
| `extended_states` | apt's Auto-Installed markers | [04](04-macos-linux-internals.md) |
| Extension record | Extra FILE record holding overflow attributes | [03](03-windows-internals-ntfs-registry.md) |
| Extent | Logical range → physical blocks | [04](04-macos-linux-internals.md) |

## F

| Term | Meaning | Chapters |
|---|---|---|
| Fact | One structured observation with module, sub-artifact, fields, optional severity | [00](00-orientation.md) |
| `[Fact]` / `[Theory]` | A test with no inputs / a test run once per data row | [12](12-testing-and-verification.md) |
| Fail closed | An error in a control denies the action | [02](02-architecture.md), [11](11-forensic-integrity-and-security.md), [13](13-licensing-and-cryptography.md) |
| Fair share | Budget split across a table's sources | [07](07-report-frontend.md) |
| `$FILE_NAME` | Name + parent reference + driver-maintained timestamps | [03](03-windows-internals-ntfs-registry.md) |
| FILE record | 1 KiB entry in the `$MFT` describing one file | [03](03-windows-internals-ntfs-registry.md) |
| File reference | 48-bit MFT entry + 16-bit sequence number | [03](03-windows-internals-ntfs-registry.md) |
| Finding | A new fact an analyzer creates, with `ThreatAnomaly` and a severity | [06](06-analyzers-pii-hashes-yara.md) |
| Firmlink | Kernel link stitching a Data-volume folder into `/` | [04](04-macos-linux-internals.md) |
| Flaky test | Passes or fails depending on timing or load | [10](10-concurrency-and-correctness.md), [12](12-testing-and-verification.md) |
| Footprint | Traces the tool itself leaves on the target | [01](01-the-problem-digital-forensics-triage.md) |
| Footprint disclosure | Per-sub-artifact counts of what was removed and why | [05](05-signal-vs-noise.md) |
| Footprint gap | A long silence between two footprint timestamps | [09](09-performance-engineering.md) |
| Footprint log | Append-only record of every side effect the tool caused, written to `footprint.json` | [00](00-orientation.md), [11](11-forensic-integrity-and-security.md) |
| Forensically sound | Collected in a way that doesn't change the evidence, or that explains every change it made | [11](11-forensic-integrity-and-security.md) |
| Forensic image | Bit-for-bit copy of a disk, including unallocated space | [01](01-the-problem-digital-forensics-triage.md) |
| Forensic soundness | Preserving integrity and being able to explain and repeat | [01](01-the-problem-digital-forensics-triage.md) |
| FSEvents | Log of changed paths per volume | [04](04-macos-linux-internals.md) |
| Full Disk Access | The TCC grant a triage tool needs | [04](04-macos-linux-internals.md) |

## G

| Term | Meaning | Chapters |
|---|---|---|
| Gateway Review | Mandatory research-and-options document approved before a module is coded | [00](00-orientation.md), [01](01-the-problem-digital-forensics-triage.md), [15](15-process-and-ai-agents.md) |
| Gustafson's law | With a growing problem, the parallel part grows and speedup scales | [09](09-performance-engineering.md) |

## H

| Term | Meaning | Chapters |
|---|---|---|
| Handoff | An on-disk checkpoint to resume in a fresh session | [15](15-process-and-ai-agents.md) |
| Hard-exclude | Never emit the record | [05](05-signal-vs-noise.md) |
| Hash conflict | MD5 and SHA-256 give opposite verdicts | [06](06-analyzers-pii-hashes-yara.md) |
| Hash (SHA-256) | A fixed-size fingerprint of data; changes completely if one bit changes | [13](13-licensing-and-cryptography.md) |
| Headless / CLI-first | Everything runnable without a GUI first | [02](02-architecture.md) |
| Headless platform | Avalonia running with no screen, for tests | [08](08-desktop-gui-avalonia.md) |
| High-water mark | The latest time ever seen, stored to detect a clock moved backwards | [13](13-licensing-and-cryptography.md) |
| Hive | One registry file (SYSTEM, SOFTWARE, NTUSER.DAT…) | [03](03-windows-internals-ntfs-registry.md) |
| HKDF | A standard way to derive purpose-labelled keys from input material | [13](13-licensing-and-cryptography.md) |
| `h_sequence` | jbd2 transaction id (big-endian) | [04](04-macos-linux-internals.md) |
| htree | Hashed-index ext4 directory | [04](04-macos-linux-internals.md) |

## I

| Term | Meaning | Chapters |
|---|---|---|
| `$I30` | Name of a directory's three index attributes | [03](03-windows-internals-ntfs-registry.md), [09](09-performance-engineering.md) |
| $I30 slack | Stale entries left in freed INDX blocks | [03](03-windows-internals-ntfs-registry.md) |
| Ignore-then-Alert | Check known-good before known-bad | [06](06-analyzers-pii-hashes-yara.md) |
| IL | CPU-neutral bytecode that .NET compiles C# into | [14](14-build-packaging-release.md) |
| IncludeNativeLibrariesForSelfExtract | Bundle native libs and extract them to temp at run time | [14](14-build-packaging-release.md) |
| Indeterminate progress | Indicator with no percentage or total | [08](08-desktop-gui-avalonia.md) |
| `$INDEX_ROOT` / `$INDEX_ALLOCATION` | Root node inside the record / other nodes in INDX blocks | [03](03-windows-internals-ntfs-registry.md) |
| INDX block | One B+-tree node, usually 4 KiB, with its own fixup | [03](03-windows-internals-ntfs-registry.md) |
| Initialized size | Bytes past this read as zero regardless of disk | [03](03-windows-internals-ntfs-registry.md) |
| Injection token | Placeholder string replaced by the generator | [07](07-report-frontend.md) |
| Inlining / `data:` URI | Embedding a file's bytes as base64 text inside CSS/HTML | [07](07-report-frontend.md) |
| Inode | File metadata without the name | [04](04-macos-linux-internals.md) |
| Inode reuse / next tenant | Freed inode number given to a new file | [04](04-macos-linux-internals.md) |
| `INotifyPropertyChanged` | Interface a VM uses to say "re-read this property" | [08](08-desktop-gui-avalonia.md) |
| `Interlocked` | Atomic read-modify-write operations | [10](10-concurrency-and-correctness.md) |
| InvariantGlobalization | No culture data; culture-neutral formatting | [14](14-build-packaging-release.md) |
| Invariant / property test | Asserts something that must hold for any input | [12](12-testing-and-verification.md) |
| Inversion of control | Stable code declares a need; callers supply the behaviour | [02](02-architecture.md) |

## J

| Term | Meaning | Chapters |
|---|---|---|
| jbd2 | ext4's journal, a ring of metadata block copies | [04](04-macos-linux-internals.md) |
| JIT / AOT | Compile to machine code at run time / at build time | [14](14-build-packaging-release.md) |
| JIT / content detection | Tailwind generating only the classes found in your sources | [07](07-report-frontend.md) |
| journald / `LPKSHHRH` | systemd binary log / its magic | [04](04-macos-linux-internals.md) |

## K

| Term | Meaning | Chapters |
|---|---|---|
| KEK | Key-encryption key: a key whose only job is to wrap another key | [13](13-licensing-and-cryptography.md) |
| Key ceremony | One-time scripted procedure to generate and back up root keys | [13](13-licensing-and-cryptography.md) |
| Key separation | Never use one key for two purposes; derive distinct keys with distinct labels | [13](13-licensing-and-cryptography.md) |
| `_kMDItemOwnerUserID` | Uid owning the indexed file (an object field) | [04](04-macos-linux-internals.md) |
| knowledgeC.db | App-usage/focus store | [04](04-macos-linux-internals.md) |
| Known-bad | Hashes of malware | [06](06-analyzers-pii-hashes-yara.md) |
| Known-good / KFF | Hashes of vendor files, used to ignore them | [06](06-analyzers-pii-hashes-yara.md) |

## L

| Term | Meaning | Chapters |
|---|---|---|
| Latency | Time for one operation | [09](09-performance-engineering.md) |
| LaunchAgent / LaunchDaemon | launchd job plist, per user / system-wide | [04](04-macos-linux-internals.md) |
| `Lazy<T>` ExecutionAndPublication | Factory runs exactly once; other callers block and share it | [10](10-concurrency-and-correctness.md) |
| LCN / VCN | Cluster number on the volume / within one file | [03](03-windows-internals-ntfs-registry.md) |
| Linked cancellation token | Token cancelled when its parent is, or independently | [08](08-desktop-gui-avalonia.md) |
| Linked token | Cancelled when any parent or itself is cancelled | [10](10-concurrency-and-correctness.md) |
| Little's law | Items in system = arrival rate × time in system | [09](09-performance-engineering.md) |
| Live forensics | Collecting from a running system | [01](01-the-problem-digital-forensics-triage.md) |
| Live Triage / Lab Mode | Fast on-scene mode vs heavy HQ analysis mode | [00](00-orientation.md) |
| LNK / Jump List | Shortcut with target metadata / per-app recent list | [03](03-windows-internals-ntfs-registry.md) |
| `$LogFile` | Metadata transaction log for crash recovery | [03](03-windows-internals-ntfs-registry.md) |
| Lookaround | Assert what is beside a match without consuming it | [06](06-analyzers-pii-hashes-yara.md) |

## M

| Term | Meaning | Chapters |
|---|---|---|
| MACB | Modified, Accessed, Changed (metadata), Born: the four file timestamps | [03](03-windows-internals-ntfs-registry.md), [11](11-forensic-integrity-and-security.md) |
| Maker/checker | Whoever builds something is not who approves it | [15](15-process-and-ai-agents.md) |
| Managed system dialogs | Avalonia-drawn file dialogs instead of GTK's | [08](08-desktop-gui-avalonia.md) |
| Matrix job | One CI job definition fanned out over variables | [14](14-build-packaging-release.md) |
| Medium+ floor / rescue | A stamped row survives if a Medium+ finding names its path or hash | [05](05-signal-vs-noise.md) |
| Memoisation | Caching a computed result so it is computed once | [09](09-performance-engineering.md) |
| Memory map | OS maps a file into memory, loading pages on demand | [06](06-analyzers-pii-hashes-yara.md) |
| Memory model | Rules for what one thread can see of another's writes | [10](10-concurrency-and-correctness.md) |
| `$MFT` | Table with one FILE record per file, including itself | [03](03-windows-internals-ntfs-registry.md) |
| Microservices | Many small programs talking over a network | [02](02-architecture.md) |
| Minifier | Rewrites CSS/JS smaller; may drop "redundant" prefixed properties | [07](07-report-frontend.md) |
| Modular monolith | One deployable program split into modules with enforced boundaries | [02](02-architecture.md) |
| MVVM | Split into Model / ViewModel / View so UI logic is testable | [02](02-architecture.md), [08](08-desktop-gui-avalonia.md) |

## N

| Term | Meaning | Chapters |
|---|---|---|
| Namespace (POSIX/Win32/DOS) | Which naming rules a `$FILE_NAME` follows | [03](03-windows-internals-ntfs-registry.md) |
| NativeAOT | Ahead-of-time native compilation of .NET | [02](02-architecture.md) |
| Native library | C/C++ code loaded by .NET (`.dll/.so/.dylib`) | [14](14-build-packaging-release.md) |
| Native runner | CI machine whose CPU matches the build target | [12](12-testing-and-verification.md) |
| Native signal | A marker the OS itself maintains | [05](05-signal-vs-noise.md) |
| NDJSON | One JSON object per line | [06](06-analyzers-pii-hashes-yara.md) |
| Negative control | Input the tool must *not* report | [12](12-testing-and-verification.md) |
| Noise | Accurate records of the machine talking to itself | [05](05-signal-vs-noise.md) |
| Notarization / stapling | Apple's malware check / attaching its ticket for offline validation | [14](14-build-packaging-release.md) |

## O

| Term | Meaning | Chapters |
|---|---|---|
| Object / actor / writer | The thing acted on / the person / the code that logged it | [05](05-signal-vs-noise.md) |
| Object / actor / writer field | What the record is about / who acted / what wrote it | [04](04-macos-linux-internals.md) |
| `[ObservableProperty]` / `[RelayCommand]` | CommunityToolkit.Mvvm generators for properties and commands | [08](08-desktop-gui-avalonia.md) |
| `O_NOATIME` | Linux `open(2)` flag: this open never updates atime (owner or `CAP_FOWNER` only) | [01](01-the-problem-digital-forensics-triage.md), [04](04-macos-linux-internals.md), [11](11-forensic-integrity-and-security.md) |
| Oracle | A trusted reference whose answer the new code must match | [12](12-testing-and-verification.md) |
| Orchestrator | The main session that plans, dispatches, verifies and merges | [15](15-process-and-ai-agents.md) |
| Order of volatility | Collect the shortest-lived evidence first | [01](01-the-problem-digital-forensics-triage.md) |
| Orphaned child | A spawned process left running after its parent stopped caring | [10](10-concurrency-and-correctness.md) |

## P

| Term | Meaning | Chapters |
|---|---|---|
| Pagination vs virtualisation | Build one page of rows vs build only visible rows while scrolling | [07](07-report-frontend.md) |
| PAM | Pluggable authentication modules; writes session open/close | [04](04-macos-linux-internals.md) |
| Path traversal (CWE-22) | `..` or separators in a name escaping the intended folder | [11](11-forensic-integrity-and-security.md) |
| PDA | Solana program-derived address, off-curve by design | [06](06-analyzers-pii-hashes-yara.md) |
| Pipes and filters | Data flows through a sequence of stages | [02](02-architecture.md) |
| pkexec / polkit | Linux graphical elevation | [08](08-desktop-gui-avalonia.md) |
| Precision / recall | Share of shown rows that matter / share of rows that matter that were shown | [05](05-signal-vs-noise.md) |
| Prefetch | Per-executable launch cache with run count and times | [03](03-windows-internals-ntfs-registry.md) |
| Prefilter | A cheap substring test before the regex | [06](06-analyzers-pii-hashes-yara.md) |
| `print-color-adjust: exact` | Ask the browser to print backgrounds as designed | [07](07-report-frontend.md) |
| Process tree kill | Killing a process and every descendant it spawned | [10](10-concurrency-and-correctness.md), [11](11-forensic-integrity-and-security.md) |
| `/proc`, `/sys` | Kernel state exposed as files | [04](04-macos-linux-internals.md) |
| PROCTITLE | Hex-encoded, NUL-separated command line | [04](04-macos-linux-internals.md) |
| Promotion | Moving a PII hit Medium → High | [06](06-analyzers-pii-hashes-yara.md) |
| Property bag | Record with a generic key/value dictionary instead of typed fields | [02](02-architecture.md) |
| Pull vs push | Consumer polls a snapshot vs producer sends every event | [10](10-concurrency-and-correctness.md) |
| Push vs pull | Per-event updates vs timed snapshot reads | [08](08-desktop-gui-avalonia.md) |

## Q

| Term | Meaning | Chapters |
|---|---|---|
| QuarantineEventsV2 | Per-user DB of downloads | [04](04-macos-linux-internals.md) |
| Queue depth | Number of I/O requests outstanding at a device | [09](09-performance-engineering.md) |

## R

| Term | Meaning | Chapters |
|---|---|---|
| Race condition | Correctness depends on timing, even with safe individual accesses | [10](10-concurrency-and-correctness.md) |
| Random pass rate | Chance a junk string passes the check | [06](06-analyzers-pii-hashes-yara.md) |
| Raw volume | The whole partition read as bytes (`\\.\C:`), bypassing the file system | [09](09-performance-engineering.md) |
| Raw volume handle | `\\.\C:` opened as a device, bypassing the file API | [03](03-windows-internals-ntfs-registry.md) |
| Raw volume read | Reading sectors of the disk and parsing the file system yourself, bypassing file APIs | [11](11-forensic-integrity-and-security.md) |
| Real-Host Verification Gate | Rule: run the real binary on a real host and prove it reached real data before calling a collector done | [00](00-orientation.md), [12](12-testing-and-verification.md), [15](15-process-and-ai-agents.md) |
| Real path | A path with every symlink resolved | [11](11-forensic-integrity-and-security.md) |
| Reconciliation | Checking a count against an independent native tool | [12](12-testing-and-verification.md) |
| Record (C#) | Immutable type with value equality; `with` makes a copy | [02](02-architecture.md) |
| `record_count` / `raw_line` | How many originals were merged / all original lines | [05](05-signal-vs-noise.md) |
| Record / `with` | Immutable-style type; shallow copy with some members replaced | [10](10-concurrency-and-correctness.md) |
| ReDoS | Regular-expression denial of service by catastrophic backtracking | [11](11-forensic-integrity-and-security.md) |
| Regex | A pattern language for text shapes | [06](06-analyzers-pii-hashes-yara.md) |
| Registry / plugin pattern | Runtime list of interface implementations callers query | [02](02-architecture.md) |
| relatime | Linux mount default: update atime only if it's ≤ mtime/ctime or >24 h old | [11](11-forensic-integrity-and-security.md) |
| Report volume budget | Cap on rows carried into the HTML | [07](07-report-frontend.md) |
| Resident / non-resident | Stored inside the FILE record / stored in clusters elsewhere | [03](03-windows-internals-ntfs-registry.md) |
| Resource class | What shared resource a module holds (`VolumeScan`, `BulkOutput`, `VolatileFirst`) | [02](02-architecture.md), [09](09-performance-engineering.md) |
| Resume vs relaunch | Continue an agent with its context vs start fresh from a brief | [15](15-process-and-ai-agents.md) |
| Revocation | Withdrawing a credential before it expires; impossible offline | [13](13-licensing-and-cryptography.md) |
| RID | .NET Runtime Identifier naming a platform build, e.g. `osx-arm64` | [00](00-orientation.md), [02](02-architecture.md), [14](14-build-packaging-release.md) |
| Runtime identifier (RID) | .NET's OS-plus-CPU target name | [12](12-testing-and-verification.md) |

## S

| Term | Meaning | Chapters |
|---|---|---|
| Salt | Non-secret extra input that makes a hash specific to this product | [13](13-licensing-and-cryptography.md) |
| Scope narrowing | Quietly dropping what cannot be tested | [15](15-process-and-ai-agents.md) |
| Sector | Smallest unit a disk reads or writes (512 or 4,096 bytes) | [03](03-windows-internals-ntfs-registry.md) |
| Sector alignment | Offset and length must be multiples of the sector size (512/4096) | [09](09-performance-engineering.md) |
| Security auditor | The review role that asks what code did to the evidence and whether it said so | [11](11-forensic-integrity-and-security.md) |
| Seek penalty | Extra time an HDD spends moving its head | [09](09-performance-engineering.md) |
| Self-contained | The publish includes the .NET runtime itself | [14](14-build-packaging-release.md) |
| Self-execution trace | A record the OS makes because a program ran (Prefetch, Amcache, Shimcache, unified log, `auth.log`) | [11](11-forensic-integrity-and-security.md) |
| SemVer | `MAJOR.MINOR.PATCH` versioning | [14](14-build-packaging-release.md) |
| Sentinel | A named special value; here, the only way to opt out of enforcement | [11](11-forensic-integrity-and-security.md), [13](13-licensing-and-cryptography.md) |
| Sequence number | Counter bumped when an MFT slot is recycled | [03](03-windows-internals-ntfs-registry.md) |
| Severity tier | Low / Medium / High / Critical | [06](06-analyzers-pii-hashes-yara.md) |
| SHA256SUMS | A list of file hashes for integrity checks | [14](14-build-packaging-release.md) |
| Shallow copy | Copy whose un-replaced members point at the same objects | [10](10-concurrency-and-correctness.md) |
| ShellBags | Explorer's per-folder view memory | [03](03-windows-internals-ntfs-registry.md) |
| Shell island | Small island with metadata, counts and the island manifest | [07](07-report-frontend.md) |
| ShimCache | Compatibility cache of exe paths + mtimes | [03](03-windows-internals-ntfs-registry.md) |
| Short read | `Stream.Read` returning fewer bytes than asked; legal | [09](09-performance-engineering.md) |
| Sidecar | Reference data shipped beside the binary on the USB (hash sets, YARA rules, OCR) | [00](00-orientation.md), [06](06-analyzers-pii-hashes-yara.md) |
| `SidecarDigests` | Hash each sidecar file once per scan, in the background | [06](06-analyzers-pii-hashes-yara.md) |
| Signed System Volume | Read-only, cryptographically sealed OS snapshot at `/` | [04](04-macos-linux-internals.md) |
| Silent zero | A broken collector returning "nothing found", indistinguishable from a legitimately empty one | [12](12-testing-and-verification.md) |
| Single-file | Managed code + runtime bundled into one executable | [14](14-build-packaging-release.md) |
| SIP | System Integrity Protection; even root can't change OS files | [04](04-macos-linux-internals.md) |
| Slack (dirent) | Unlinked entry swallowed by the previous `rec_len` | [04](04-macos-linux-internals.md) |
| Smart match | Offline stem + thesaurus query expansion | [06](06-analyzers-pii-hashes-yara.md) |
| Sparse run | A run with no clusters that reads as zeros | [03](03-windows-internals-ntfs-registry.md) |
| Split line | Permanent footprint line with per-phase timings | [09](09-performance-engineering.md) |
| Spotlight store | Metadata index in `.Spotlight-V100` | [04](04-macos-linux-internals.md) |
| Stable sort | Sort that keeps the relative order of equal keys | [10](10-concurrency-and-correctness.md) |
| Stacking context | A layer within which `z-index` is scoped; `backdrop-filter` creates one | [07](07-report-frontend.md) |
| `$STANDARD_INFORMATION` | User-settable timestamps and attributes | [03](03-windows-internals-ntfs-registry.md) |
| Static chrome / live surface | Surfaces that never / constantly change during a scan | [08](08-desktop-gui-avalonia.md) |
| strictatime / relatime / noatime / lazytime | Linux atime update policies | [04](04-macos-linux-internals.md) |
| Stricter test double | A fake that rejects anything the real thing would reject | [15](15-process-and-ai-agents.md) |
| Structured concurrency | A scope doesn't exit while its tasks still run | [10](10-concurrency-and-correctness.md) |
| Subagent | A separately launched model conversation with its own role and tools | [15](15-process-and-ai-agents.md) |
| Sub-artifact | A named evidence type inside a module ("USB History") | [00](00-orientation.md) |
| `sub` scoping | Limit a path rule to one sub-artifact | [05](05-signal-vs-noise.md) |
| Superblock | ext4's volume header at byte 1,024 | [04](04-macos-linux-internals.md) |
| Survival gate | Prove named evidence still survives a filtering change | [05](05-signal-vs-noise.md), [15](15-process-and-ai-agents.md) |
| Synthetic fixture | Test input built by the test from the format spec, never real data | [12](12-testing-and-verification.md) |
| `/System/Volumes/Data` | Where the Data volume is mounted | [04](04-macos-linux-internals.md) |

## T

| Term | Meaning | Chapters |
|---|---|---|
| Target | The machine being examined, i.e. the suspect's or victim's computer | [00](00-orientation.md) |
| Task | A promise of a future result; not a thread | [10](10-concurrency-and-correctness.md) |
| `TaskCompletionSource` | A task you complete manually; a barrier in tests | [10](10-concurrency-and-correctness.md) |
| TCC | Per-app privacy consent; blocks even root | [04](04-macos-linux-internals.md) |
| Test double | A stand-in object that imitates a real dependency | [12](12-testing-and-verification.md) |
| Test seam | A hook that lets a test trigger what a timer normally would | [08](08-desktop-gui-avalonia.md), [10](10-concurrency-and-correctness.md) |
| `@theme` | Tailwind v4 block defining design tokens as CSS variables and utilities | [07](07-report-frontend.md) |
| Thread | An OS-scheduled path of execution sharing the process's memory | [10](10-concurrency-and-correctness.md) |
| Thread pool | Reusable worker threads for short work items | [10](10-concurrency-and-correctness.md) |
| Throughput | Work (bytes, records) finished per second | [09](09-performance-engineering.md) |
| Timestomping | Faking SI timestamps with `SetFileTime` | [03](03-windows-internals-ntfs-registry.md) |
| Time-to-first-paint | Delay until the user sees anything | [07](07-report-frontend.md) |
| TPL | Task Parallel Library: `Task`, `Parallel.For` and friends | [09](09-performance-engineering.md) |
| Trait | Key/value metadata on a test, used to filter runs | [12](12-testing-and-verification.md), [14](14-build-packaging-release.md) |
| Transaction log (.LOG1/.LOG2) | Pending hive changes not yet written back | [03](03-windows-internals-ntfs-registry.md) |
| Tree-shaking | Removing exports nothing imports | [07](07-report-frontend.md) |
| Triage | Fast, targeted, read-only collection to decide what matters first | [00](00-orientation.md), [01](01-the-problem-digital-forensics-triage.md) |
| Trimming | Removing unused code at publish | [14](14-build-packaging-release.md) |
| Tripwire | Real-host test that fails only when real data existed but nothing was decoded | [12](12-testing-and-verification.md) |
| Trust anchor | What the verifier trusts without proof: embedded public keys + sealed table | [13](13-licensing-and-cryptography.md) |
| Trusted field (`_UID`) | Added by journald, not the sender — but describes the writer | [04](04-macos-linux-internals.md) |

## U

| Term | Meaning | Chapters |
|---|---|---|
| UAC / `requireAdministrator` | Windows elevation prompt raised from the manifest | [08](08-desktop-gui-avalonia.md) |
| UI thread / dispatcher | The one thread allowed to touch controls, and its work queue | [08](08-desktop-gui-avalonia.md), [10](10-concurrency-and-correctness.md) |
| Unbuffered / direct I/O | Reads that bypass the OS page cache and go to the device | [09](09-performance-engineering.md) |
| Unified log / tracev3 | macOS binary logging | [04](04-macos-linux-internals.md) |
| Update sequence array (fixup) | Torn-write check: last 2 bytes of each 512 bytes | [03](03-windows-internals-ntfs-registry.md) |
| USE method | For each resource, check Utilization, Saturation, Errors | [09](09-performance-engineering.md) |
| UserAssist | ROT13 Explorer launch counters per user | [03](03-windows-internals-ntfs-registry.md) |
| `$UsnJrnl:$J` | Change journal of create/delete/rename events | [03](03-windows-internals-ntfs-registry.md) |

## V

| Term | Meaning | Chapters |
|---|---|---|
| Vacuous truth | An assertion that passes because nothing was checked | [12](12-testing-and-verification.md) |
| vite-plugin-singlefile | Vite plugin that inlines all JS/CSS/assets into one HTML | [07](07-report-frontend.md) |
| `volatile` | Field whose reads/writes aren't cached or reordered across it | [10](10-concurrency-and-correctness.md) |
| Volume role | System, Data, Preboot, Recovery, VM | [04](04-macos-linux-internals.md) |
| VSS store file | Where a shadow copy's data and metadata really live | [03](03-windows-internals-ntfs-registry.md) |

## W

| Term | Meaning | Chapters |
|---|---|---|
| Wall-clock time | Time the operator actually waits | [09](09-performance-engineering.md) |
| Warm vs cold cache | Whether data is already in RAM from a previous run | [09](09-performance-engineering.md) |
| Worktree | A second working directory on its own branch, sharing one repository | [15](15-process-and-ai-agents.md) |
| Write blocker | Hardware that passes reads and drops writes | [01](01-the-problem-digital-forensics-triage.md) |

## X

| Term | Meaning | Chapters |
|---|---|---|
| XAML / `.axaml` | XML markup describing the control tree | [08](08-desktop-gui-avalonia.md) |
| XSS sink | API that parses a string as HTML/JS | [07](07-report-frontend.md) |
| xUnit.net | The .NET test framework ForenSight uses (v2.9) | [12](12-testing-and-verification.md) |
| XWayland / `xhost +SI:localuser:root` | X11 compatibility on Wayland; grant root access to the display | [08](08-desktop-gui-avalonia.md) |
| XXE | XML External Entity: an XML file that makes the parser fetch or read other resources | [11](11-forensic-integrity-and-security.md) |

## Y

| Term | Meaning | Chapters |
|---|---|---|
| YARA / YARA-X | Content rule language and its Rust engine | [06](06-analyzers-pii-hashes-yara.md) |

## Z

| Term | Meaning | Chapters |
|---|---|---|
| Zip bomb | A small archive that expands to enormous size or record counts | [11](11-forensic-integrity-and-security.md) |
