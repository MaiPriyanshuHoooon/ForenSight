# ForenSight — Technical Question Bank

500+ questions and answers covering the tool, its architecture, every registered module, the
artefact families those modules parse, and the forensic subject matter behind them.

**How to use this.** Sections A–C are doctrine and architecture; D–R walk the module registry in
order; S–V cover analysis, reporting, deployment and law; W covers the honest ceilings. If you are
preparing for a demo, read A, C, S and W — those are where the hard questions land.

**Ground rules for answering technical questions in a demo:** give the mechanism, not the marketing.
If you do not know, say the artefact name and offer to look it up. Never invent a number.

---

## A. Triage doctrine and first principles

**A1. What is digital forensic triage?**
The rapid on-scene assessment of a device to decide what to seize, what to image, and what to
prioritise — performed in minutes, under time pressure, usually while the machine is still running.
It is a targeting decision, not a full examination.

**A2. Why not just image everything?**
A full forensic image of a 2 TB disk takes hours and produces a backlog. Most jurisdictions are
already months behind on lab queues. Triage exists to make sure the things that go into that queue
are the things worth queuing, and to capture the state that will not survive the trip.

**A3. What is lost if you do not triage on scene?**
Everything volatile: running processes, established network connections, mounted encrypted volumes,
RAM contents, logged-in sessions, and the fact that a full-disk-encrypted machine was unlocked at the
time of seizure. Power down first and that is gone permanently.

**A4. Why does full-disk encryption make on-scene triage urgent?**
Because an unlocked FDE volume is readable and a locked one is not. If the machine is running with
BitLocker or FileVault unlocked, that is the only window in which the data is accessible without a
key. Detecting that state before power-down is the single highest-value on-scene finding.

**A5. What does "high signal-to-noise" mean for a triage tool?**
That the output surfaces user intent and attacker execution, and aggressively filters the operating
system talking to itself. A tool that reports 1,500 distribution packages the suspect never installed
has not helped anyone.

**A6. Give a concrete example of triage noise.**
A Linux installed-applications listing that reports every package the distribution shipped —
`libc6`, icon themes, kernel modules. The rule ForenSight uses instead: keep packages the user
explicitly installed, keep pre-installed packages that ship a desktop entry (a human can launch it,
so it is in scope), and drop auto-installed packages with no desktop entry.

**A7. Why is a pre-installed application still evidence?**
Because a suspect using Firefox is evidence of browsing regardless of who put Firefox there. The
question is not "who installed it" but "did a person use it".

**A8. What is the difference between Live Triage and Lab Mode?**
Live Triage is the fast on-scene pass: metadata, hashes, high-value directories. Lab Mode unlocks
the heavy work — document parsing, OCR, deep indexing, unallocated carving — that is meant to run
later, at headquarters, not while officers are standing in a room.

**A9. Why are they separate modes rather than a speed setting?**
Because they answer different questions under different constraints. A slider invites an operator to
turn it up on scene and start a multi-hour job at the worst possible moment. Two named modes make the
choice explicit.

**A10. What is the "order of magnitude" rule in the interface?**
Options that turn a minutes-long scan into an hours-long one are never armed by a bulk action such
as Select All, and the screen states their cost. Slow alone is not the bar — plenty of worthwhile
options cost time. Changing the order of magnitude is.

**A11. Who is the intended operator?**
Law enforcement, defence, incident responders and forensic examiners. The on-scene user may not be a
forensic specialist; the lab user is.

**A12. What is the "zero-footprint" claim, precisely?**
That the tool never creates, modifies or deletes anything on the target system, and writes only to
the output folder the operator names. Where that is not fully achievable on a live machine, the
residue is documented rather than hidden.

**A13. Is zero footprint actually achievable?**
Not literally, on a live machine. Executing a binary on Windows can create Prefetch and USB device
records. Reading a file through standard APIs updates its access time on most systems. ForenSight's
position is disclosure: state the residue per artefact in the footprint log.

**A14. Why does access-time mutation matter?**
Because access times are evidence. If your tool updates the access time of every file it reads, you
have destroyed the ability to say when the suspect last opened it. Modification and change times are
never mutated; access time is disclosed where the platform forces it.

**A15. What is a "fact" in this system?**
The atomic unit of output: a module id, a named sub-artefact, a classification, a dictionary of
fields, and a severity that is null unless an analyzer set it.

**A16. Why do collectors never assign severity?**
So that the evidence and the judgement about the evidence are separate artefacts. A defence can
challenge the scoring without challenging the collection, and the scoring rules can be audited
independently of the parsers.

**A17. What are the two fact classifications?**
`SystemContextMetric` — baseline context — and `ThreatAnomaly`, set only by analyzers when a fact is
promoted because it failed a rule.

**A18. What are the severity tiers?**
Four: Low, Medium, High and Critical. Critical carries two separable finding classes on the same
tier — active full-disk encryption or a running encryptor, and a live indicator match.

**A19. Why only four tiers?**
Because a fifth invites per-component invention and the tiers stop meaning the same thing in two
places. They are fixed, and they render identically in badges, chart segments and table flags.

**A20. What distinguishes the two Critical classes?**
`CriticalFde` is emitted only for active full-disk encryption or a running encryptor process.
`CriticalIoc` is emitted only for a live indicator — a known-bad image currently running, or an
ESTABLISHED socket to a known-bad endpoint. A dormant, on-disk-only indicator match stays High.

**A21. Why is a dormant indicator not Critical?**
Because Critical means "act now, before you power this down". A file on disk will still be there
after imaging. A running process and an open socket will not.

**A22. What is the Medium-to-High promotion rule?**
Promotion is always a checksum, never a heuristic. Luhn for payment cards, Base58Check or bech32 for
Bitcoin, EIP-55 for Ethereum. A shape match alone stays Medium.

**A23. Why insist on checksums?**
Because shape-matching a sixteen-digit number finds every order number, part number and timestamp on
the machine. The checksum is what separates a card number from a coincidence.

**A24. What is the "broken versus legitimately empty" problem?**
A correct-for-forensics tool degrades to empty and discloses rather than throwing. That makes a
broken collector and a genuinely empty one indistinguishable: no exception, no failed test, just
"nothing found" — which is a legitimate result.

**A25. How does ForenSight defend against it?**
By requiring every OS-specific collector to be run on a real host and proven to have reached real
data before it is called done; by preferring tripwire tests that fail when no candidate path resolves
on the matching OS; and by never treating an absent warning as a confirmation in the interface.

**A26. Has that class of bug actually shipped here?**
Yes — a macOS collector read a path that does not exist on any modern Mac and returned zero facts for
a week, silently, having passed automated tests and three review passes. That incident is why the
real-host verification rule exists.

**A27. Why is "it returned empty and empty is allowed" not verification?**
Because that is precisely what the bug looks like. Verification means proving the collector reached
real data, or proving the empty result is legitimate for a stated reason.

**A28. What is a Gateway Review?**
A required written analysis before any new artefact family is coded: how tier-one commercial tools
handle it, how the open-source baseline handles it, a specific cross-reference against the closest
analog, and two or three architectural options with a recommendation. No code until it is approved.

**A29. How many exist?**
Forty-two, including the ones that were declined — browser/network temporal correlation and snapshot
creation for thumbnails among them. Recording the rejections is the point; it stops the same idea
being re-proposed and re-rejected.

**A30. Does fixing a module need a new Gateway Review?**
No. An approved module can be fixed and extended freely. A genuinely new artefact family needs its
own.

**A31. What does "one artefact, one module" mean?**
No two modules may collect the same artefact. Where one module already owns it, the other discloses
in the footprint log which module owns it, so an empty row is never read as absence on the target.

**A32. Why does redundancy matter beyond tidiness?**
Because duplicated collection doubles the cost of the expensive operations and, worse, produces two
rows for one real-world thing — which inflates counts and makes a machine look busier than it was.

**A33. What is the aggregation rule for multi-record events?**
One thing a person did is one row. Where a format decomposes a single act into several sub-records
sharing a correlating key, they are merged into one consolidated row carrying a record count and
every original raw line, so the full evidentiary record survives.

**A34. Give an example.**
Linux `auditd` writes SYSCALL plus PROCTITLE, and often CWD, PATH, EXECVE and AVC, for one syscall —
seven to ten rows for one act. They correlate on timestamp plus serial, and are merged into a single
row with the command as the headline.

**A35. Why correlate on timestamp and serial rather than serial alone?**
Because the audit serial resets and collides across timestamps. Serial alone merges unrelated events.

**A36. What is the difference between hard-exclude and classify-and-hide?**
Hard-exclude means never parsed, never emitted — reserved for high-volume operating-system noise
where no suspect could have hidden anything. Classify-and-hide means collected, stamped and hidden
behind a one-click toggle — used for anything in a suspect-accessible location.

**A37. What is the dividing question?**
Could a suspect have put something here? If yes, classify and hide. If it is purely the operating
system talking to itself, hard-exclude.

**A38. Why not hide everything and let the operator unhide?**
Because volume itself is a cost: scan time, report size, and the attention of the person reading it.
Kernel ring-buffer lines are not evidence in any case, and parsing them is pure expense.

**A39. What is the "plain language column" rule?**
No raw operating-system field names in output. Not `dwFileAttributes` or `szExeName` — `File Path`,
`Execution Time`, `User Account`. Hex flags, bitmasks and raw epochs are decoded, or shown decoded
alongside the raw value.

**A40. Why prune columns that are almost always empty?**
Because every surviving column must answer a triage question: who did it, what was run, when, where
is the evidence, why is it suspicious. A column that is empty on 99% of rows answers none of them
and pushes the ones that do off the screen.

---

## B. Architecture

**B1. What is the overall shape?**
A single-process modular monolith. No microservices, no localhost API surface, one directional data
flow: target → collectors → ephemeral store → analyzers → report generator → static HTML.

**B2. Why a monolith?**
Because the tool runs on a seized machine from a USB stick. Every additional process, port or service
is another thing to disclose, another failure mode, and another thing a defence can ask about.

**B3. What is the technology stack?**
C# on .NET 8 with NativeAOT single-file publish for the engine and CLI, Avalonia UI for the desktop
application, and a Vite-built single-file HTML report with precompiled Tailwind and vendored
Chart.js.

**B4. Why C# rather than Python?**
Python was tried and rejected for packaging and distribution reasons. Shipping a self-contained
single binary per platform matters more here than language preference.

**B5. Why Avalonia rather than Electron?**
Because the tool must ship as a self-contained binary on forensic media, and bundling a browser
runtime for a five-screen wizard is a large amount of attack surface and disk for nothing.

**B6. What is the module registry?**
The single place that knows which modules exist. It performs OS detection and entitlement filtering
and exposes only what applies to the detected host and licence tier.

**B7. Why does the interface never hardcode an OS check?**
Because two places that decide what runs will eventually disagree. The registry decides; the
interface renders what it is given.

**B8. What is the composition root?**
`ModuleRegistration.RegisterDefaults`, called identically by the CLI and the GUI. A module is
registered there and nowhere else.

**B9. Can Core reference Modules?**
No. Where Core needs module behaviour it takes a delegate. That keeps the fact model and the runner
independent of the parsers.

**B10. Where does shared parsing live?**
In a `common/` layer, not duplicated per operating system. Before writing a plist, SQLite, LNK,
bencode or LevelDB reader, the existing one is used.

**B11. What is the ephemeral store?**
An in-memory, temp-scoped SQLite store that holds the run's facts and is wiped on exit. Only the
explicitly exported report folder persists.

**B12. Why SQLite in memory rather than a list?**
Because the report generator and the live interface both need to query and aggregate a large fact set
while the scan is still writing to it.

**B13. Is the store thread-safe?**
Yes, behind a single store-wide lock. Reads materialise inside it, so a poll from the interface
briefly blocks the writing scan thread — acceptable at this scale and documented as such.

**B14. How does a collector report progress?**
Through a broadcaster carrying a phase, an activity, and real counts of items and hits. There is no
percentage and no invented total.

**B15. What is the difference between phase and activity?**
Phase names the module and belongs to the scan runner. Activity names what that module is doing right
now and belongs to the collector — a sub-artefact name, a directory, a carve position.

**B16. Why were they separated?**
Because collectors used to overwrite the phase with their own label, so three different modules all
announced "Artifact Carving" and the header told an operator watching one module that a different one
was running.

**B17. How do facts reach the store during a long module?**
Collectors publish them as they are produced. The scan runner de-duplicates by reference identity, so
a collector may publish, return, or both, without any fact being stored twice.

**B18. Why reference identity rather than value equality?**
Because two genuinely distinct facts can compare equal as records — same fields, different rows —
and dropping one of those would lose evidence.

**B19. What happens if a collector throws?**
It is caught, recorded in the footprint log with the exception type, and the run continues. Anything
it had already published live is kept: partial evidence from a failed collector is still evidence.

**B20. What is the fault isolation model?**
Three levels: one sub-artefact, one tier, one module. A failure at any level costs only that level
and is disclosed by name and exception type.

**B21. Why is the analyzer phase a plain sequence rather than a graph?**
So every analyzer sees the same immutable snapshot of collector facts and never each other's
findings. Ordering between analyzers then cannot matter.

**B22. Can an analyzer read the target?**
No, by construction. Analyzers receive facts and have no target access in their interface.

**B23. What is the CLI-first rule?**
Every module must be invocable and verifiable headlessly before any interface wiring. The desktop
application is a thin shell over the same registry, with no divergent code paths.

**B24. What does `--target` mean?**
It is not a general search root. Most modules ignore it and read fixed operating-system locations.
Only content extraction walks it, and carving reads it as a raw byte surface.

**B25. Why is that counter-intuitive design correct?**
Because artefact locations are defined by the operating system, not by the operator. A registry hive
is where Windows puts it regardless of what path was typed.

**B26. What is the sidecar?**
Operator-supplied reference data carried on the same media: keyword lists, regex lists, hashsets,
YARA rules, the OCR binaries and language models, RAM acquirers, MAC vendor data.

**B27. How is the sidecar located?**
Beside the binary in the shipping layout. Where nothing is beside the binary, the nearest enclosing
`sidecar` tree is used and the fallback is recorded in the footprint log. An explicit path always
wins.

**B28. Why did that need fixing?**
Because in a build tree the binary sits in a build output directory with no reference data, so every
image reported OCR as unprovisioned — indistinguishable from a picture with no writing in it.

**B29. What is a scan template?**
A named profile that expands to the same module and flag inputs an operator would type. It resolves
from the sidecar first, then an embedded catalog, then a literal file path.

**B30. Why allow a sidecar override of templates?**
So a unit can standardise its own scan profile on its own media without a new build.

---

## C. Forensic soundness

**C1. What exactly does read-only mean here?**
No creation, modification or deletion on the target. No caching to the target disk. No application
logs, crash dumps or telemetry in release builds.

**C2. Why no logs in release builds?**
Because a log file is a write. A forensic tool that writes its own log onto the seized machine has
contaminated the scene to record that it did not contaminate the scene.

**C3. How are file reads performed?**
Through read-only shared handles. Where a target file must not be locked, reads go through a
dedicated unlocked reader that is honest about its per-platform ceiling.

**C4. Why does locking matter?**
Because taking a lock — even an advisory one — on a suspect's file is an interaction with the target,
and it makes reads of live files such as an open browser database fail outright instead of sharing.

**C5. What is the position on shell invocation?**
No shell string concatenation, ever. Every process spawn uses an argument array, which removes
command injection as a category — including from a suspect-controlled filename.

**C6. Are external binaries verified?**
Yes. Every sidecar binary is hashed and recorded in the footprint log before it is executed. RAM
acquirers additionally require a signed manifest that is verified first.

**C7. What is runtime OS gating?**
A platform-specific feature checks the runtime operating system and returns an empty result set
cleanly on the wrong platform. It never throws and never blindly executes.

**C8. Why not compile per platform instead?**
Because one binary per platform still ships every module, and a Windows-only parser reached on macOS
must degrade rather than crash the run.

**C9. Why no hardcoded absolute paths?**
Because they are wrong on some machines even within one operating system — a relocated home, a
roaming profile, a redirected Documents folder. Paths resolve through platform special-folder APIs.

**C10. What is the macOS System/Data volume split?**
Since Catalina, the root volume is read-only System and user data lives on a separate Data volume.
Some paths are firmlinked back to root and some are not.

**C11. Which macOS paths are not reachable from root?**
The FSEvents store, the Spotlight store and the document-revisions store exist on the Data volume and
are missing at root. Users, the install log, LaunchAgents, the privacy database and cron tabs are
firmlinked and reachable from both.

**C12. What breaks if you assume otherwise?**
Exactly the bug that shipped: a collector reads a root path that does not exist, returns zero facts,
and looks like a machine with no history.

**C13. Why is relative-path computation dangerous on macOS?**
Because a firmlinked path relative to the Data volume can compute as escaping the volume even though
both paths are the same inode. The volume actually holding a path has to be resolved properly.

**C14. Can you trust the platform to enumerate volumes?**
No, and this was verified. On macOS the standard drive enumeration omits the Data volume and reports
an unmounted volume as present. It matches neither the mount table nor reality.

**C15. What is the footprint log?**
A per-run record of every side effect: child processes spawned with their arguments, privileged
reads, network emissions, skipped paths with reasons, caps hit, and every disclosed residue.

**C16. Who reads it?**
The report renders it as a Scan Integrity view, and it ships as `footprint.json` beside the report.
It is also the record that makes a thin result explainable.

**C17. What is a coverage gap?**
A file the tool could not read, as opposed to one it read and found nothing in. Encrypted, corrupt,
over a size cap, timed out, or a capability not provisioned. Coverage gaps are kept and reported; a
file read successfully with no content is dropped and disclosed in aggregate.

**C18. Why is a password-protected document kept as a finding?**
Because concealment is itself a signal. A file that could not be opened is a lead, not a blank.

**C19. How does the tool handle hostile input?**
Every byte from the target is treated as untrusted. Document extraction runs under a per-file
wall-clock deadline; a hostile container cannot stall the scan.

**C20. What is the residual risk on that deadline?**
It races the extraction against a timer and cannot forcibly stop a synchronous parse underneath. The
scan moves on, but the abandoned work may keep one worker thread busy until process exit. That is
documented, not hidden.

**C21. Why disclose a residual risk at all?**
Because a reviewer who finds it themselves will assume everything else is hidden too. Disclosure is
cheaper than the doubt.

**C22. How is the output folder treated?**
As the only writable location. It is created by the runner and everything the run produces — report,
facts, footprint, carved bodies, memory images — goes there and nowhere else.

**C23. Is the report self-contained?**
Yes. One HTML file with everything inlined — styles, fonts, chart library, and the data blob. It
opens on any machine with no network and no reader software.

**C24. Why does that matter forensically?**
Because an exhibit that needs a CDN to render is an exhibit that renders differently in two years,
or not at all, and that fetches something from the internet when a court opens it.

**C25. Is there a print path?**
Yes. The report carries a print stylesheet that flattens glass and glow effects for a clean evidence
document, and printing expands every view rather than only the page on screen.

**C26. Why does printing need special handling?**
Because the tables are paginated for performance. Without a print flush, a printed exhibit would
contain one page of a ten-thousand-row table and look complete.

**C27. What is asserted by the forensic-integrity test suite?**
That a scan writes nothing inside the target tree, creates no new entry in the system temp directory,
does not mutate access, modification or change times on artefacts it merely matched, does not loop on
symlink cycles, does not escape its root, and does not abort on an access-denied directory.

**C28. How large is the test suite?**
Over 2,700 tests, of which the forensic-integrity suite is a dedicated part that runs the real CLI
out-of-process against synthetic fixtures.

**C29. Why synthetic fixtures rather than real case data?**
Because real case data must never enter a source repository, and because a synthetic fixture can be
constructed to contain the exact edge case being asserted.

**C30. What is the limitation of synthetic fixtures?**
They build their own directories and therefore never touch the real operating-system path — so they
pass whether or not the collector's real path is correct. That is why real-host verification is a
separate, mandatory gate.

---

## D. OS Artifacts (`crossplatform.osmetrics`)

**D1. What does this module collect?**
Host and system context: USB device history, recently logged-on users, installed applications, mapped
network drives, saved Wi-Fi networks, user accounts, operating-system install information, hardware
footprint, and firewall state.

**D2. Why is USB history a triage priority?**
Because it evidences data movement — what was attached, and therefore what else to look for or seize.
It is often the fastest route to a second device.

**D3. What does USB history look like on macOS?**
Recovered from Finder's favourite-volumes shared-file list, from the bookmark's target path. It
yields the volume name and mount point but no connect timestamp, vendor or product ID, and no serial
— an unmounted volume's bookmark stores none of those.

**D4. Why does that matter to state explicitly?**
Because an examiner reading a USB table expects serials. Saying the source cannot provide them is
different from the device not having one.

**D5. Can a disk image masquerade as a USB device there?**
A volume served by a disk image cannot be told apart from physical media in that source, because the
entry carries no device record. A network share also mounts under the same location. All three are
disclosed.

**D6. Where does Windows USB history come from?**
The registry's USB storage records, cross-referenced with setup logs. Those carry vendor, product and
serial information that the macOS source does not.

**D7. What is collected for saved Wi-Fi networks?**
Network name, security type, first and last connected times, connection mode, auto-join state,
hidden-network flag, collocated networks seen alongside, channels observed, how it was added, and the
interface.

**D8. Why is Wi-Fi history forensically valuable?**
Because it is a location history. The set of networks a laptop has joined places the device
geographically and temporally without any GPS data.

**D9. Why did a macOS scan show only network names?**
Because the connection-history store is root-readable only. Run unprivileged, every history column is
empty for that reason — not because the machine has no history. The report says so.

**D10. Are Wi-Fi passwords collected?**
Only with an explicit opt-in flag. Network names, security type and connection times are always
collected; the cleartext keys are a separate decision because it decrypts a credential store.

**D11. How are macOS Wi-Fi passwords read?**
By decrypting the System keychain in-process from read-only reads, rather than shelling out per item.
It requires root, because it needs the system key file.

**D12. Why in-process rather than the platform tool?**
Because the per-item shell-out raised an authorization dialog on the target for every network — 63 on
a measured host. In-process raises none, which is the correct posture on a seized machine.

**D13. Is that a general keychain dumper?**
No. It is restricted to AirPort network-password items only, by an explicit guardrail.

**D14. What is collected for installed applications?**
The applications a person could actually use, with their install provenance where the platform
records it — deliberately not the full package inventory.

**D15. What is collected for user accounts?**
The account list with the attributes that matter for attribution: names, identifiers, and the
platform's own record of account type.

**D16. Why are mapped network drives interesting?**
Because they show data that lives somewhere else. A mapped share is a pointer to a second location
that may need its own warrant.

**D17. What is the hardware footprint sub-artefact?**
The immutable identifying context of the machine — the baseline that lets two reports be attributed
to the same physical device.

**D18. Why collect firewall state?**
Because a disabled firewall is context for the network findings, and a rule set is sometimes an
artefact of deliberate configuration for exfiltration or remote access.

**D19. Does this module report the external IP?**
Only on explicit opt-in. It is the single outbound request the tool can make, and when it is off the
footprint log records that it was deliberately not sought.

**D20. Why record a negative like that?**
So a reviewer can tell "we chose not to" from "it failed" from "the tool cannot".

---

## E. Browser Data (`crossplatform.browser`)

**E1. Which browsers are supported?**
The Chromium family, Firefox, and Safari on macOS, each through its own collector against its own
on-disk format.

**E2. What is collected?**
Browsing history, downloads, bookmarks, cookies metadata, cache metadata, saved-login metadata,
autofill metadata, open tabs and sessions, search terms, top sites, extensions, browser wallet
extensions, deleted history recovered from free pages, downloads without a source URL, and sites
missing from history.

**E3. Why "metadata" for cookies and saved logins?**
Because the forensic value is the site, the account and the timing — not the secret. The report is
explicit that the value is not extracted.

**E4. What is "deleted history recovered"?**
Rows recovered from within the browser's own database file after deletion — a SQLite delete marks
pages free rather than erasing them, so records often survive until the space is reused.

**E5. Why is that especially valuable?**
Because deliberately cleared history is an act. Recovering it is both content and evidence of
concealment.

**E6. What is "downloads without a source URL"?**
A downloaded file whose provenance record is missing. It indicates either a cleared record or a
transfer that did not come through the browser's normal path.

**E7. What is "sites missing from history"?**
Sites present in one browser structure but absent from the history table — the signature of selective
deletion rather than a full clear.

**E8. Why is selective deletion a stronger signal than a full clear?**
Because a full clear is routine hygiene. Removing specific entries while leaving the rest is
targeted.

**E9. How are browser databases read while the browser is running?**
Through share-permissive reads that tolerate an open writer, because the alternative fails on exactly
the live machine that triage targets.

**E10. Are browser profiles enumerated for all users?**
Elevated, every resolved user home is enumerated. Unprivileged, only the current user — and the
footprint log records which of the two happened.

**E11. What is collected about extensions?**
The installed set with identifying detail, and separately those that are cryptocurrency wallets.

**E12. Why call out wallet extensions specifically?**
Because a browser wallet is a financial instrument and a line of investigation, not just another
add-on.

**E13. What is the "default browser" treatment in the report?**
Where the facts name the machine's default browser, that source's rows lead the table — because it is
the one the person actually used.

**E14. What browser plumbing is excluded?**
Component and preference internals — content-decryption manifests, file-type policies, certificate
revocation caches, shader caches, crash reporting. That is installation state, not activity.

**E15. Why exclude it rather than hide it?**
Because a generic text sweep over a browser profile finds only that plumbing, and the actual browsing
data is owned by this module and parsed properly.

**E16. Was browser/network temporal correlation built?**
No. It was proposed and declined at Gateway Review. Correlating a browser visit with a network
connection by time alone produces confident-looking coincidences.

**E17. Why is that the right call?**
Because a triage tool that manufactures a link between two independent artefacts has invented
evidence. The two facts are both in the report; the analyst draws the line.

**E18. What is collected for open tabs and sessions?**
The session state a browser keeps for restore — which is a snapshot of what was on screen, and
therefore what the machine was being used for.

**E19. Why are search terms separated from history?**
Because a search term is intent expressed in the suspect's own words, and it is what a keyword sweep
should hit first.

**E20. What is cache metadata used for?**
To evidence that content was rendered on the machine even where the history entry is gone — the cache
outlives the history row.

---

## F. File Types (`crossplatform.filecategory`)

**F1. What does this module do?**
It walks the operating system's own high-value locations and classifies what it finds into
investigative categories, then fingerprints the candidates.

**F2. What categories does it recognise?**
Application families that matter to an investigation — messaging, P2P, dark-web, gaming, VPN, crypto
wallets — plus archive contents, wallet contents, and encrypted-file indicators.

**F3. Why is a VPN client a category?**
Because it explains an absence. If the network artefacts are thin, a VPN client tells you why.

**F4. Why are gaming applications a category?**
Because their chat and voice channels are used for contact, and because game installations are a
common location for hidden storage.

**F5. Does it walk `--target`?**
No. Scope comes from the catalog's operating-system and home locations plus mounted removable
volumes. The report states that explicitly, so a file outside those roots being absent is not
evidence it does not exist.

**F6. What is removable-media intake?**
Mounted external volumes are added to the scope, because a device attached at the time of seizure is
part of the scene.

**F7. What is the two-stage hashing model?**
Stage one is a metadata and short-header pass that never opens a file body. Stage two hashes only the
files that survive stage one.

**F8. Why does that distinction matter forensically?**
Because stage one must not touch access times on files it merely matched, and the test suite asserts
exactly that.

**F9. What is the size prefilter?**
Where a known-bad hashset provides file sizes, only candidates matching a known size are hashed — so
a non-candidate costs zero additional target reads.

**F10. What if the hashset has no sizes?**
Then it falls back to hashing every remaining candidate, which is slower but complete. It never
guesses at a subset.

**F11. What is the per-file hashing cap?**
500 MB. Files above it are not read and are named in the report. The cap applies to every run,
including the widened one — that flag widens which files are considered, not the size limit.

**F12. Why name the skipped files?**
Because otherwise their absence from the hash results reads as a clearance.

**F13. What does the widened option do?**
It fingerprints every readable file in the chosen folders, system folders included, rather than the
default high-value locations.

**F14. Why include system folders deliberately?**
Because that is exactly where planted malware hides — a binary that looks like it belongs.

**F15. Why is that option excluded from Select All?**
Because it changes the order of magnitude of the scan. A measured elevated run sat in this module for
over an hour with it on.

**F16. What is the inert-format filter?**
A short header read that decides whether a file can be skipped without hashing it, based on format
alone. It consults no path list, so nothing is skipped for where it sits.

**F17. Why must it not consult a path list?**
Because the whole premise of a malware sweep is that location does not clear a file.

**F18. What is the archive-contents sub-artefact?**
The entries inside an archive, enumerated without extracting them, so a name inside a zip is
searchable.

**F19. What is a content/extension mismatch?**
A file whose bytes do not match its name — a picture that is really a program. It is reported as a
decoded fact about the file, not as a score.

**F20. What is the per-walk match cap?**
A ceiling on matches from a single directory group, disclosed when hit, so one enormous directory
cannot consume the whole result.

---

## G. Encryption and FDE (`crossplatform.encryption`, `analyzers.encryption`)

**G1. What does the encryption module detect?**
Full-disk encryption volume state, potential encrypted containers, volume header signatures, archive
encryption, encrypted-attribute files, and — as an opt-in — a recovery key the operating system
already holds.

**G2. Why is FDE state a Critical finding?**
Because it changes what the officer must do in the next sixty seconds. An unlocked FDE volume is
readable now and unreadable after power-down.

**G3. What is a volume header signature?**
The on-disk marker that identifies an encrypted container format even when the file has no revealing
name or extension.

**G4. Why does a container need signature detection at all?**
Because encrypted containers are routinely disguised as ordinary files. The name tells you nothing;
the header does.

**G5. What is the entropy triage stage?**
An opt-in stage that measures Shannon entropy of large unclassified files, because high entropy with
no recognised format is the signature of either encryption or compression.

**G6. Why is entropy only an indicator?**
Because compressed media is also high-entropy. It narrows the candidate set; it does not prove
encryption.

**G7. Why is the entropy stage opt-in?**
Because it reads file bodies, which is beyond the metadata-only posture of the default pass.

**G8. What does the BitLocker option do?**
It reads the recovery key or protector information that Windows already holds, on explicit opt-in,
with elevation, disclosed in both the footprint log and the report.

**G9. What is collected without that flag?**
Protector presence and type only — that the volume is protected and by what mechanism, without the
secret.

**G10. Does the tool break encryption?**
No. It detects state and reads keys the operating system is already holding for an authorised user.

**G11. What is a running encryptor process?**
A process matching the known set of encryption and ransomware tooling, detected live. It is one of
the two Critical classes because it is actively changing the evidence.

**G12. Why is that Critical rather than High?**
Because every second it runs, more of the disk becomes unreadable. It is the definition of act-now.

**G13. Is the encryptor dictionary operator-extensible?**
Yes, from the sidecar, merged with the built-in set.

**G14. What is archive encryption detection?**
Reading the archive's own encryption bit rather than attempting a password. It reports that the
contents are protected.

**G15. What is an EFS-encrypted file?**
A file encrypted by the Windows Encrypting File System, detected from its attribute rather than its
contents.

**G16. Why report those separately from FDE?**
Because they have different implications: FDE is a whole-volume key decision, EFS is per-file and
tied to a specific user account.

**G17. What does the encryption analyzer add?**
Severity. The collector reports state; the analyzer decides when that state is Critical.

**G18. Why is that split worth the indirection?**
Because the rule that decides Critical is then a single auditable place, rather than a judgement
scattered through a parser.

**G19. Is a locked volume useless?**
No — it is a finding. Knowing a volume is locked, and by what, directs the seizure and the key
strategy.

**G20. What is the anti-forensics angle here?**
Encrypted containers, wiped free space and encryption tooling are together evidence of deliberate
concealment, which is often independently probative.

---

## H. Live System (`crossplatform.liveioc`, `analyzers.liveioc`)

**H1. What does this module capture?**
The volatile state of a running machine: process snapshot, network connections, connected devices
from the ARP cache, visible Wi-Fi networks, live persistence, process memory maps and footprints,
memory statistics and pressure, swap usage, and an optional desktop screenshot.

**H2. Why is this the most time-critical module?**
Because every item in it ceases to exist at power-down.

**H3. What is captured for network connections?**
The socket table with endpoints, state and owning process — which is what turns an IP address into an
attributable act.

**H4. Why does connection state matter for severity?**
Because ESTABLISHED means it is happening now. That is the difference between the Critical live
indicator class and a High dormant one.

**H5. What is the ARP-cache device list?**
The machines the target has recently communicated with on its local segment — a passive map of the
network the device sits in.

**H6. Why read the ARP cache passively rather than sweeping?**
Because a sweep emits packets onto the suspect's network, which is observable by anything monitoring
it. The passive read is free.

**H7. What does the active network sweep do?**
Sends one datagram per candidate host on eligible narrow subnets to make the host's own stack resolve
them, then re-reads the passive cache.

**H8. Why is it off by default?**
Because it puts traffic on the network. It is opt-in, disclosed with subnets and datagram counts, and
skipped in Lab Mode.

**H9. Why skipped in Lab Mode?**
Because in the lab you are not on the suspect's network, so the sweep is meaningless and the emission
is pure cost.

**H10. What is reverse DNS and why is it opt-in?**
Resolving discovered addresses to names. Each lookup is a query made from the target machine using
the target's resolver — outbound traffic the operator cannot recall, potentially logged by the
suspect's own infrastructure.

**H11. What is the cap on it?**
256 distinct addresses, fully disclosed. The raw address is always kept; the hostname is an extra
column.

**H12. Why keep the raw address regardless?**
So a blank hostname unambiguously means "not looked up" rather than "does not resolve".

**H13. Can it scan for visible Wi-Fi networks on macOS?**
No, and the reason is stated in the report. The tool that used to do it has been removed by Apple,
the remaining system report gives only the current association, and the surviving API requires
Location Services authorization — a prompt plus a privacy record written to the seized machine.

**H14. Why refuse that rather than take the prompt?**
Because writing a privacy authorization record to the target is a modification of the scene, for a
list of neighbouring network names.

**H15. What is the desktop screenshot option?**
An opt-in capture of what is on screen at the moment of the scan — evidence of what the machine was
being used for when officers arrived.

**H16. Why is it not on by default?**
Because it captures whatever is on screen, including material unrelated to the warrant.

**H17. What is a process memory map?**
The mapped regions of a running process, which is how injected code and unbacked executable memory
become visible without a full memory image.

**H18. What does the live IoC analyzer do?**
It matches live state against indicator data — known-bad process image hashes, and command-and-control
endpoint lists — and assigns the live Critical class only where the indicator is genuinely live.

**H19. Where does indicator data come from?**
The sidecar, as operator-supplied lists. There is no cloud lookup.

**H20. Why no cloud lookup?**
Because it would mean transmitting artefacts from a seized machine to a third party, from the
suspect's own network.

---

## I. RAM Acquisition (`crossplatform.ramacquisition`)

**I1. What does this module do?**
Captures physical memory where the platform allows it, writing the image only to the output
destination.

**I2. Why capture RAM at all?**
Because it holds what exists nowhere else: encryption keys, decrypted document contents, chat windows,
process state, and credentials that vanish at power-down.

**I3. Is it on by default?**
No. It is opt-in and is never part of the default fast pass.

**I4. Why not default it on given how valuable it is?**
Because it produces a very large file and, on some platforms, loads a kernel driver — both of which
are decisions an operator must make deliberately.

**I5. What happens on macOS?**
A full physical image is not possible on Apple Silicon. The module collects logical volatile state
instead, and says so.

**I6. Why is that honest rather than a failure?**
Because the alternative is a tool that appears to offer memory capture on a platform where it cannot
deliver it.

**I7. How are the acquirer binaries protected?**
They are pinned in a signed manifest that is verified before any acquirer executes, and each binary
is hashed and logged before it runs.

**I8. Why does that matter?**
Because an acquirer runs with the highest privilege in the system. A swapped binary would be the
worst possible compromise, and the manifest is what makes substitution detectable.

**I9. Where is the image written?**
Only to the operator-named output folder. Never to the target.

**I10. What is the RAM manifest in the report?**
A structured record of the capture — what was acquired, by which acquirer, with what hashes — rendered
as a dedicated card rather than a generic table, because it is one record with fixed fields.

**I11. Is a memory image analysed by this tool?**
No. It is captured and hashed for downstream analysis in a dedicated memory-forensics tool.

**I12. Why not analyse it?**
Because memory analysis is a specialist discipline with mature tooling, and a triage tool that did it
badly would be worse than one that does not do it.

**I13. Does loading a driver contradict zero footprint?**
It is a real footprint and it is disclosed as one. This is exactly the case the honest-disclosure rule
exists for.

**I14. Can it be run without elevation?**
No. Physical memory acquisition requires privilege on every supported platform.

**I15. What is captured about memory even without acquisition?**
Memory statistics, memory pressure, swap usage and per-process memory footprints — which characterise
the machine's state without a full image.

---

## J. Deleted Files (`crossplatform.deletedfiles`)

**J1. What does this module recover?**
Deleted-file metadata across several filesystem-specific tiers plus the platform trash locations.

**J2. Which tiers exist?**
Trash and Recycle Bin on every platform; NTFS `$MFT` on Windows; the ext4 journal, XFS log and btrfs
backup roots on Linux; and APFS snapshots on macOS.

**J3. What is the Recycle Bin sub-artefact?**
The deleted items the operating system still holds, with their original paths and deletion times —
which is metadata a raw carve cannot recover.

**J4. Why is original path so valuable?**
Because a carved file has no name, no path and no timestamps. A trash record has all three.

**J5. What is the NTFS `$MFT`?**
The master file table — the record of every file on an NTFS volume, including entries marked deleted
whose records have not yet been reused.

**J6. What does the `$UsnJrnl` add?**
The update sequence number journal: a change log of filesystem operations, which gives you deletions
and renames as events with times.

**J7. Why is a rename forensically interesting?**
Because renaming to hide is an act, and a journal shows the before and after.

**J8. What is the ext4 journal tier?**
Recovery of deleted inode metadata from the filesystem's own journal, which retains recent metadata
after the directory entry is gone.

**J9. What is the btrfs backup-roots tier?**
Older filesystem roots that btrfs retains, which reference trees as they were before recent changes —
effectively a set of historical views.

**J10. What is the XFS log tier?**
The same idea against the XFS journal format.

**J11. What is the APFS snapshot tier?**
Local snapshots the operating system keeps, which can be mounted read-only to find files deleted
since the snapshot was taken.

**J12. What is the footprint of that mount?**
It briefly adds one entry to the machine's mount table, removed automatically, and never writes to
the disk. It is disclosed.

**J13. Why is it only used when the faster method finds nothing?**
Because it is the more invasive of the two, and the ordering means the mount happens only when it is
the difference between a result and nothing.

**J14. What is the "system deletions" option?**
By default the module reports files a person deleted. The option adds files the operating system
removed on its own.

**J15. Why is that not the default?**
Because the operating system deletes constantly, and its housekeeping buries the human acts.

**J16. What is the Windows servicing option?**
Windows update servicing files were 99.97% of a real deleted-file sweep and filled the entire result
cap before a single user document appeared. They are off unless the update stack is itself the
subject.

**J17. What is the "whole filesystem" option?**
The walks normally cover the locations that record what a person did. This covers every record on the
volume, which is far slower and mostly returns the operating system's bookkeeping.

**J18. What is the recoverability disclosure?**
A statement of what could and could not be recovered and why — so a thin result is attributable to a
cause.

**J19. Does deleted-file recovery restore file contents?**
Metadata recovery gives you the record. Content recovery is carving's job, and the two are separate
modules for that reason.

**J20. Why separate them?**
Because they have different costs, different confidence levels and different evidentiary weight. A
named, timestamped record and an anonymous carved blob are not the same exhibit.

---

## K. Carved Files (`crossplatform.carving`)

**K1. What is file carving?**
Recovering files from raw bytes by recognising their headers and footers, without any filesystem
metadata.

**K2. When is it the only option?**
When the filesystem records are gone — overwritten directory entries, a formatted volume, or
unallocated space.

**K3. What does a carved file lack?**
Its name, its path and all of its timestamps. It is content without provenance.

**K4. Why say that in the report?**
Because a carved image and a file recovered from the trash carry very different evidentiary weight,
and the report must not let them blur.

**K5. What is the sliding-window scan?**
The surface is read in windows with a header-length overlap, so an object whose header straddles a
window boundary is still found.

**K6. What is the free-space-only option?**
It restricts the scan to the volume's free extents using the allocation map, so allocated data
already recoverable by name is not carved a second time.

**K7. What happens if the allocation map cannot be read?**
It fails open to the full surface rather than guessing at a subset, and says so. An unreadable map
must never quietly shrink the recovery surface.

**K8. Why is that the right failure direction?**
Because a partial scan and a clean scan produce the same "N objects carved" line, and the difference
would be invisible.

**K9. Why is the allocation map read even in full-surface mode?**
For its cluster size, which is the step size fragment reassembly searches on.

**K10. What is fragment reassembly?**
Joining non-adjacent fragments of one file that the filesystem scattered, using the format's own
per-chunk checksum to confirm the join.

**K11. How confident is a reassembled join?**
It is confirmed rather than inferred: a wrong fragment fails the format's CRC with probability about
one in four billion. The fragment byte ranges are listed so the join can be independently re-derived.

**K12. Why list the offsets?**
Because a reassembled file is an inference, and an inference in an exhibit must be reproducible by
the other side.

**K13. Is a reassembled file marked differently?**
Yes, explicitly, and the contiguous case is also stated explicitly rather than left as an absent
field.

**K14. What bounds a carve run?**
A maximum file count and a maximum total byte budget, so a run cannot grow without limit.

**K15. What happens when an object is cut short?**
It is written as far as it was readable, marked incomplete, and its hashes are stated to cover only
the bytes actually recovered.

**K16. Why hash a partial file at all?**
So the exhibit is verifiable as what was recovered, which is the honest claim.

**K17. Where do carved bodies go?**
Into a subfolder of the output directory, never the target, with both SHA-256 and MD5.

**K18. Why is carving the slowest thing in the product?**
Because it reads every byte of the surface. On a full disk that is unavoidable and is why it belongs
in Lab Mode.

**K19. How does an operator know it is progressing?**
It reports its position as a percentage of the surface per window, not only when it finds something —
a carve that finds nothing for ten minutes still shows movement.

**K20. Can it be cancelled?**
Yes, checked per window refill. Before that it had no cancellation path at all, which made the
Cancel button appear dead during the longest operation in the product.

---

## L. Document Text (`crossplatform.contentextraction`)

**L1. What does this module do?**
Turns document and image bytes into searchable text, so keyword, regex and PII matching can reach
inside files rather than only their names.

**L2. Which formats are handled?**
PDF, the modern Office formats, legacy Office formats, RTF and plain text, email formats, archives,
and images through OCR.

**L3. Why is it Lab-Mode-only?**
Because opening every document body and running OCR is heavy, and it reads far beyond the
metadata-only posture triage requires.

**L4. Is Lab Mode alone enough to turn it on?**
No. It is double-gated: Lab Mode must be on and the operator must pass the explicit flag.

**L5. What happens if the flag is passed without Lab Mode?**
Nothing runs, and the footprint log says why — because a silent no-op is how an operator loses an
hour.

**L6. How does OCR work?**
Through a bundled per-platform Tesseract binary on the sidecar, invoked as a child process with an
argument array.

**L7. Why a child process rather than an in-process library?**
For process isolation against hostile files. The same reasoning was used to choose the YARA CLI over
the in-process library.

**L8. Why is the OCR payload per-platform?**
Because one stick travels between Windows, macOS and Linux targets in the same job, and a Mach-O and
an ELF would collide on one filename. Language data is shared because it is ABI-free.

**L9. What happens if OCR is not provisioned?**
It is a disclosed skip, never a throw. But note that this looks identical to an image with no writing
in it, which is why the sidecar resolution had to be fixed.

**L10. How are OCR languages chosen?**
From the language files actually present on the sidecar. Dropping an additional language file on the
stick changes the behaviour with no rebuild.

**L11. Why does that matter for Indian casework?**
Because an Aadhaar or PAN card is bilingual. With English alone the tool tries to read Devanagari as
Latin and produces garbage that also corrupts the English around it. With both, the English fields
come out clean.

**L12. What happens with an image-only PDF?**
It is rasterized and OCR'd, because managed text extraction returns nothing for a scanned document.

**L13. What bounds OCR cost?**
A per-invocation time budget, a per-file aggregate deadline, and a maximum number of rasterized pages
per PDF — with pages beyond that disclosed as not scanned.

**L14. What is the per-file extraction deadline?**
A wall-clock ceiling on one candidate's entire extraction, including attachment recursion, so one
hostile container cannot stall the whole scan.

**L15. What is the attachment recursion?**
Documents and emails carry embedded files, which are extracted and processed to a bounded depth, with
the container path recorded.

**L16. Why record the container path?**
Because "found inside this email attachment" is materially different from "found on the desktop".

**L17. What happens to a binary body?**
It is not printed as a string. It is replaced by a hash and a hex preview and classified, which is
itself a finding — a key blob is evidence.

**L18. Which files are dropped from the exhibit?**
Ones that were read successfully and contain no text — mostly photographs with no writing. They are
counted and disclosed in aggregate.

**L19. Which are kept despite being empty?**
Coverage gaps: encrypted, corrupt, over a cap, timed out, or a capability not provisioned.

**L20. How does the sweep decide where to walk?**
A target that is a user's home resolves to the curated document roots. Any other target is walked in
full, with the user document roots inside it enumerated first.

**L21. Why enumerate the picture folders first?**
Because pictures are what a triage sweep is most often looking for — a photographed document, a
screenshot of a chat, an identity card — and because the order decides which root a file is filed
under in the report.

**L22. Was there a cap on how many files it would consider?**
There was, and it was removed. It was reached on a real sweep by application-support trees and plug-in
artwork, so the operator's own Downloads and Desktop pictures were never enumerated at all.

**L23. Why is a cap like that worse than a slow scan?**
Because it silently decides which evidence the scan sees, on nothing but directory order, and the
report still looks complete.

**L24. What replaced it?**
Nothing — ordering replaced it. The user's document roots are walked first, everything is walked, and
Lab Mode is the mode that is allowed to run long.

**L25. What is the entity extraction on top of text?**
Extracted text passes through the same always-on regex and PII engine as every other fact, so no
analyzer change was needed for keyword matching to reach document interiors.

**L26. What is the saved search index?**
An optional encrypted index of the extracted text written beside the report, so the same content can
be searched later without re-running the scan.

**L27. How is it protected?**
Always encrypted, keyed either by a passphrase — which opens on any machine — or bound to the licence
USB, which opens only on that licence.

**L28. Why is the passphrase minimum enforced?**
Because the file holds extracted document text, and a short passphrase on that is a false sense of
protection.

**L29. Where does scratch work go?**
An ephemeral off-target scratch directory, purged recursively on exit, and a failed purge is
disclosed rather than swallowed.

**L30. Why disclose a failed purge?**
Because decoded attachment bytes and rendered page images are real evidentiary content, and a reader
must be told the residual path survives.

---

## M. Windows Artifacts (`windows.artifacts`, `windows.artifacts.lab`)

**M1. What does the Windows module parse?**
The operating system's own execution and activity artefacts: Prefetch, UserAssist, BAM/DAM,
ShellBags, Run keys, Scheduled Tasks, Recent Items, Volume Shadow Copies, page and hibernation files,
and the filesystem timeline.

**M2. What is Prefetch?**
A Windows performance feature that records that a program ran, when it last ran, how many times, and
which files it referenced during startup.

**M3. Why is Prefetch the first thing an examiner looks at?**
Because it is direct evidence of execution, with a count and a time, for programs that may no longer
exist on disk.

**M4. What does the referenced-file list give you?**
The paths the program touched at launch — which locates the data a program was working on, including
paths on volumes no longer attached.

**M5. Is Prefetch always present?**
No. It is disabled on some systems and on some SSD configurations, and it retains a limited number of
entries. Absence is not evidence a program never ran.

**M6. What is UserAssist?**
A registry record of GUI program launches per user, with run counts and last-run times — attribution
that Prefetch does not provide.

**M7. Why is UserAssist obfuscated?**
The entries are ROT13-encoded, which is trivially decoded and is decoded in the output rather than
shown raw.

**M8. What is BAM/DAM?**
Background and Desktop Activity Moderator — a Windows power-management record that incidentally
preserves the full path of executed binaries with a last-execution time, per user.

**M9. Why is BAM valuable when Prefetch exists?**
Because it survives in cases where Prefetch does not, and it carries the user identifier, so it
attributes execution to an account.

**M10. What are ShellBags?**
Registry records of folder browsing — which folders a user opened in Explorer, their view settings and
when. They persist after the folder is deleted.

**M11. Why do ShellBags matter after deletion?**
Because they prove the user navigated to a folder that no longer exists, including on removable media
and network shares.

**M12. What are Run keys?**
Registry locations executed at logon or boot. They are the classic user-level persistence mechanism.

**M13. Why filter Run keys?**
Because the default set is populated by the operating system and legitimate software. The
investigative value is in non-default, user-initiated or untrusted entries.

**M14. What are Scheduled Tasks?**
The Windows task scheduler's stored jobs — a persistence and automation mechanism that survives
reboots and can run with elevated privilege.

**M15. What are Recent Items and Jump Lists?**
Per-user records of recently opened documents, including the originating path — which links a user to
a file even when the file is gone.

**M16. What are LNK files?**
Windows shortcuts, which embed the target path, volume serial and timestamps of the file they point
at — so a shortcut is a witness to a file that may never have been on this machine's disk.

**M17. What are Volume Shadow Copies?**
Point-in-time snapshots Windows keeps, which can contain earlier versions of files including ones
since deleted or altered.

**M18. Why are they high value?**
Because they are the closest thing Windows has to a time machine, and suspects rarely clear them.

**M19. What is the known ceiling on shadow copy enumeration here?**
The catalog on real hosts is frequently empty; the useful metadata lives in the store files rather
than the catalog. That is a recorded blocker rather than a claimed capability.

**M20. What are the page and hibernation files?**
The paging file and the hibernation image — both of which contain fragments of memory written to
disk, including data from processes that have long exited.

**M21. Why collect them rather than analyse them?**
Because they are memory-class evidence for a specialist tool. The triage job is to identify, hash and
export them.

**M22. What is the file activity timeline?**
A reconstruction of filesystem activity ordered by the timestamps that actually record what was done.

**M23. Why does the choice of timestamp field matter?**
Because a file created with the operating system image years ago and modified yesterday sorts as
years ago if you pick creation time. Modification and event times answer "what was done here";
creation time is a different and much weaker question.

**M24. What are Windows Event Logs?**
The structured system log in EVTX format, covering logons, service installs, privilege use, process
creation where auditing is enabled, and much else.

**M25. Why is there an investigative subset by default?**
Because the full event set is overwhelmingly routine system chatter with no user attribution. The
default is the investigative set; an option adds everything.

**M26. Which events matter most on scene?**
Logon and logoff events with types, account creation and privilege changes, service installation, and
scheduled task creation.

**M27. Why does logon type matter?**
Because it distinguishes someone at the keyboard from a network session from a remote desktop
connection — which is the difference between the suspect and an intruder.

**M28. What is the Lab variant of these modules?**
The deeper pass over the same artefact families, meant to run at headquarters rather than on scene.

**M29. Which Windows directories are excluded by default?**
The stock operating system trees — the side-by-side store, the system directories, installer caches,
the assembly cache, servicing, fonts, globalization tables, the .NET install, the application
compatibility shims, inbox shell components, the update stack, and the emulation caches on ARM.

**M30. Which Windows directories are deliberately not excluded?**
The driver information directory, because its setup log is first-insert USB evidence; Prefetch;
Tasks; and Temp. Those record an actor's actions, not the vendor's.

**M31. Why is Temp not excluded?**
Because Temp is where things are staged, and a suspect can put something there. It is classified and
hidden rather than dropped.

**M32. What is raw volume reading used for?**
Reading filesystem structures that the standard file APIs will not expose, such as the master file
table.

**M33. Does raw volume access need elevation?**
Yes, and unprivileged it is a disclosed skip rather than a throw.

**M34. What is the ARM64 Windows consideration for OCR?**
No native ARM64 Windows build of the OCR engine is published by anyone, so the x64 bundle is used and
runs under the operating system's emulation. That was verified on a real ARM64 Windows 11 host.

**M35. Why does that need saying?**
Because otherwise an ARM64 Windows scan would report OCR as unprovisioned — which looks exactly like
an image with no text.

**M36. What is the recycle-bin metadata format?**
Windows stores a per-item record alongside the deleted content that preserves the original path,
size and deletion time.

**M37. Why is the original path the key field?**
Because it is what a carved recovery can never give you.

**M38. What is the registry, structurally?**
A set of hive files — a hierarchical database of keys and values that Windows and applications use for
configuration and state, and which incidentally records a great deal of user activity.

**M39. Which hives matter most?**
The per-user hive for user activity, the software hive for installed applications, and the system hive
for devices and services.

**M40. Why parse hives directly rather than through the API?**
Because direct parsing works against a mounted image and does not require the live registry, and
because it avoids the API mutating anything.

---

## N. macOS Artifacts (`macos.artifacts`, `macos.artifacts.lab`)

**N1. What does the macOS module parse?**
FSEvents, the Spotlight store, QuickLook thumbnail cache, privacy grants, Gatekeeper configuration,
download provenance, the install log, application usage, persistence locations, shell history, SSH
keys and trust, and the APFS recovery volume.

**N2. What is FSEvents?**
The filesystem event stream macOS keeps for applications that watch directories. It is a rolling log
of what changed, where.

**N3. Why is FSEvents forensically valuable?**
Because it records that a path existed and changed, even after the file is gone. It is a shadow of
deleted activity.

**N4. Where does the FSEvents store actually live?**
On the Data volume. It is not firmlinked to the root volume, which is precisely the bug that shipped
here — a collector read the root path, found nothing, and looked correct.

**N5. What is the Spotlight store?**
The macOS search index — a database of file metadata, and in many cases content-derived attributes,
covering files that may since have been deleted.

**N6. Why is it high value?**
Because it is an index of everything that was on the machine, maintained by the operating system,
including names and metadata for removed files.

**N7. What is the QuickLook thumbnail cache?**
Cached previews of files the user viewed in Finder — which means an image of a document that may no
longer exist.

**N8. Why is a thumbnail evidence?**
Because it is a rendering of content the user actually looked at. In possession cases that is
directly probative.

**N9. Was thumbnail generation ever considered?**
Creating a snapshot in order to generate thumbnails was proposed and declined at Gateway Review,
because it would be a write to the target.

**N10. What is TCC?**
Transparency, Consent and Control — the macOS privacy system that records which applications were
granted access to the camera, microphone, screen recording, full disk and other protected resources.

**N11. Why do privacy grants matter?**
Because they show what an application was permitted to do, and a grant to an unexpected application is
itself a finding.

**N12. Does root bypass TCC?**
No. This is the single most common misconception about macOS forensics. Root does not grant access to
TCC-protected paths; Full Disk Access, granted to the responsible process, does.

**N13. What is Gatekeeper?**
The macOS mechanism that blocks unsigned or unnotarized software. Its configuration state tells you
whether protections were deliberately disabled.

**N14. Why is a disabled Gatekeeper a finding?**
Because disabling it is a deliberate act that precedes running untrusted software.

**N15. What is the quarantine attribute?**
An extended attribute macOS writes on downloaded files recording where they came from and when — a
provenance record attached to the file itself.

**N16. Why is quarantine provenance so useful?**
Because it links a file on disk to the URL and the application that fetched it, independently of
browser history.

**N17. What is the install log?**
The macOS record of software installation events, which survives the removal of the software itself.

**N18. What are launch agents and daemons?**
The macOS persistence mechanism — property lists that instruct the system to run something at login
or boot.

**N19. Why separate agents from daemons?**
Because one runs in a user session and the other runs as the system, which is a privilege and
attribution difference.

**N20. What is collected for application usage?**
The operating system's own record of which applications were used and when, which is execution
evidence attributable to a user.

**N21. What is the APFS recovery volume sub-artefact?**
The recovery partition's state, which matters for what can be booted and what encryption posture the
machine has.

**N22. What is a property list?**
Apple's structured configuration format, in both XML and binary encodings, used for essentially all
macOS configuration and much application state.

**N23. Why does binary plist parsing matter?**
Because most real plists on a modern Mac are binary, and a text-only reader silently sees nothing.

**N24. What is a shared file list?**
The macOS structure behind recent items and favourites, which stores bookmarks containing target
paths and volume information.

**N25. What is the Data volume implication for scanning?**
Any assumption that an artefact is reachable under the root path is unsafe. The volume actually
holding a path must be resolved.

**N26. Which macOS trees are excluded by default?**
The system volume, the shared system libraries, the system-wide caches and Apple's own application
support — the operating system reading itself back.

**N27. Why is `/usr/local` deliberately not excluded?**
Because that is where locally installed software lives, which is user intent.

**N28. Why are `/usr/bin` and `/usr/sbin` not excluded?**
Because a tampered stock binary is exactly what an indicator sweep is looking for.

**N29. What is the keychain, and what is read from it?**
The macOS credential store. Only AirPort network-password items are read, and only on explicit
opt-in, by an in-process decryption that raises no dialogs on the target.

**N30. Why not shell out to the platform tool?**
Because it raises an authorization dialog per item on the seized machine — 63 on a measured host.

**N31. What is SIP?**
System Integrity Protection, which restricts modification of system locations even for root. It
constrains what any tool can do on a Mac, including ours.

**N32. What is a DataVault?**
A kernel-enforced protection stronger than file permissions, which denies reads to root outright.
Some macOS caches are DataVaults, which is why Full Disk Access is required and root is not enough.

**N33. What is shell command history on macOS?**
The per-user shell history files, which are among the highest-value artefacts on any Unix-like system
because they are the user's own words.

**N34. Why is shell history so valuable?**
Because it records intent and technique verbatim — the commands typed, in order, with no
interpretation layer.

**N35. What is collected about SSH?**
Keys and trust relationships, which map the machines this one could reach and the machines that
trusted it.

---

## O. Linux Artifacts (`linux.artifacts`, `linux.artifacts.lab`)

**O1. What does the Linux module parse?**
Accounts, authentication and logon records across several formats, the audit log, journald, syslog,
package history, persistence mechanisms, shell history, recent files, mount configuration and SSH
trust.

**O2. Why are there several logon record formats?**
Because the ecosystem has moved through them: the classic binary accounting files, the newer database
formats, and the systemd journal — and which exists depends on the distribution and its age.

**O3. What is wtmp/btmp/utmp?**
The traditional binary accounting files: successful logins, failed logins, and currently logged-in
sessions respectively.

**O4. Why is btmp specifically interesting?**
Because it records failed attempts, which is where brute force and lateral movement show up.

**O5. What is wtmpdb/lastlog2?**
The newer database-backed replacements adopted by recent distributions, carrying the same
information in a different store.

**O6. Why support both?**
Because a modern distribution may have either, and reading only one produces a confident empty
result on the other.

**O7. What is journald?**
The systemd structured logging system, which supersedes syslog on most current distributions and
stores entries in a binary format.

**O8. What is filtered out of journald by default?**
Kernel ring-buffer lines and routine service chatter with no user attribution — hard-excluded, because
no suspect could have hidden anything there and the volume is enormous.

**O9. What is auditd?**
The Linux kernel audit framework, which records syscall-level events including file access, execution
and privilege changes.

**O10. Why does auditd need aggregation?**
Because one syscall generates several records — the syscall record, the process title, and often the
working directory, path, execution arguments and access-control decision. Seven to ten rows for one
act.

**O11. How are they merged?**
On timestamp plus serial, into a single row synthesising who acted, what executed, in what context
and whether it succeeded — carrying a record count and every original raw line.

**O12. What is PROCTITLE and why decode it?**
It is the hex-encoded command line. Left raw it is unreadable; decoded into the merged row it is the
headline of the event.

**O13. How is sudo handled?**
A single elevation writes a session-opened record, a command record and a session-closed record,
sharing a process id within seconds. They become one row with the command as the headline.

**O14. What is collected for package history?**
Installation and removal events from the distribution's package manager — Debian-family, RPM-family
and the RPM database itself.

**O15. Why is package history better than a package list?**
Because it has times. When something was installed is a fact; that it is installed is a state.

**O16. How is the installed-applications noise problem solved?**
Keep what the user explicitly installed, keep pre-installed packages that ship a desktop entry, and
hard-exclude auto-installed packages with no desktop entry.

**O17. Why use the package manager's own auto-installed marker?**
Because it is a native signal the operating system already maintains, and it does not rot the way a
hand-built denylist of package names does.

**O18. What persistence mechanisms are covered?**
Cron, systemd units, the XDG autostart specification, and the legacy local startup script.

**O19. Why is XDG autostart worth separating?**
Because it is user-level desktop persistence — it runs when a person logs into a graphical session,
which is different in attribution from a system service.

**O20. What is `rc.local`?**
The legacy local startup script. It is obsolete, which is exactly why it is worth checking: nothing
legitimate uses it any more.

**O21. What is collected for shell history?**
The per-user history files across the common shells, which are the highest-signal artefact on a Linux
box.

**O22. What is the recent-files artefact?**
The desktop environment's record of recently opened documents, in the freedesktop bookmark format.

**O23. Why parse mount configuration?**
Because it reveals storage that is not currently attached — network shares, encrypted volumes,
external disks — which is a map of where else the data lives.

**O24. Which Linux trees are excluded by default?**
The distribution's own share and library trees, the boot directory, snap images, package manager
state and caches, and the kernel pseudo-filesystems.

**O25. Why are pseudo-filesystems pruned before descending rather than filtered after?**
Because enumerating a live process's transient entries races the kernel and throws mid-walk, and
walking them at all is pure cost with zero yield.

**O26. What happened when that was not done?**
One I/O error from a process directory escaped the enumerator and abandoned the rest of the walk,
silently dropping 44 user documents between two otherwise-identical sweeps.

**O27. What is the delegated-config rule?**
A generic text sweep does not walk configuration and state trees that dedicated collectors already
parse properly. Reading them again as undifferentiated text produced rows with no hits at all.

**O28. Is that the same as excluding them entirely?**
No. A modified configuration file is evidence, and a hash sweep or indicator scan still reaches it.
Only the text sweep opts out.

**O29. What is log integrity as a sub-artefact?**
An assessment of whether the log record itself appears intact — because a gap in a log is a finding.

**O30. Why is a log gap a finding?**
Because logs are cleared deliberately far more often than they fail by accident.

---

## P. Containers (`linux.containers`, `linux.containers.lab`)

**P1. Why do containers need their own module?**
Because a container's filesystem is layered and its contents do not appear in a normal walk of the
host filesystem in a usable form.

**P2. Which runtimes are covered?**
Docker and Podman.

**P3. What is collected for Docker?**
Containers, container logs, volumes, the daemon socket, and registry credentials.

**P4. Why are registry credentials a finding?**
Because they are credentials, and because they identify infrastructure the suspect controls.

**P5. Why is the daemon socket interesting?**
Because access to it is effectively root on the host, so its exposure is a privilege finding.

**P6. What is a container upper layer?**
The writable layer holding everything changed since the image — which is precisely the part that is
the suspect's work rather than the vendor's.

**P7. What is an image baseline?**
The unchanged image contents, used to distinguish what shipped from what was added.

**P8. What is a whiteout file?**
The marker a layered filesystem uses to record that a file from a lower layer was deleted — so it is
deleted-file evidence specific to containers.

**P9. Why is a whiteout so useful?**
Because it names a file that was removed, and often the content is still present in the layer below.

**P10. What is collected for container volumes?**
The volumes themselves and, in the Lab variant, their content — because a volume is where persistent
container data lives.

**P11. Why are container logs filtered by default?**
Because full log output is service chatter. The default is the lines that record a person or process
acting; an option adds everything.

**P12. Are container files hashed?**
In the Lab variant, layer and volume content is hashed against known-bad sets with the same discipline
as the host filesystem.

**P13. Why did containers need a Gateway Review of their own?**
Because they are a distinct artefact family with distinct on-disk structures, not an extension of
filesystem collection.

**P14. Is Windows or macOS container support included?**
It was reviewed as its own gateway. On those platforms containers run inside a virtual machine, which
changes the problem entirely.

**P15. Why does that change the problem?**
Because the container filesystem is inside a disk image belonging to the virtual machine, so host-side
walking does not reach it.

**P16. What is the anti-forensic use of containers?**
Doing work inside a container leaves much less on the host, and destroying the container destroys most
of the trace. The layers and whiteouts are what survive.

**P17. What is collected about container changes?**
The differences from the image, which is the concise statement of what was done inside.

**P18. Are running containers treated differently from stopped ones?**
A running container is live state and belongs with the volatile findings; a stopped one is on-disk
evidence.

**P19. Why enumerate volumes separately from containers?**
Because a volume outlives the container that used it, and is often the only surviving artefact.

**P20. What is the ceiling here?**
Coverage is of the on-disk structures these runtimes keep. A container built to leave nothing and
destroyed cleanly leaves correspondingly little, and the report does not pretend otherwise.

---

## Q. Analyzers, detection and scoring

**Q1. What are the five analyzers?**
Keyword and hash matching, encryption severity, live indicator matching, operating-system artefact
risk, and machine posture.

**Q2. Why is machine posture registered last?**
Because it correlates the findings every other analyzer and collector produced, so it must see them
all.

**Q3. What does the keyword and hash analyzer do?**
It iterates every string field of every fact and applies keyword lists, regular expressions, the
built-in PII engine, and known-bad and known-good hash matching.

**Q4. Why does it iterate every string field rather than named fields?**
Because that is what lets a new module's output be searchable with no analyzer change. Document text
extraction needed zero analyzer work to become matchable.

**Q5. What PII types are recognised?**
Email addresses, phone numbers, payment card numbers, national identifiers, cryptocurrency addresses
in multiple formats, and operator-defined patterns from the sidecar.

**Q6. Which of those are checksum-validated?**
Payment cards by Luhn, Bitcoin by Base58Check and bech32, Ethereum by EIP-55. Those are the ones
eligible for promotion to High.

**Q7. What is a known-good hashset used for?**
Suppression. A file matching a known-good set is a stock operating system file and is cleared, which
is what makes the known-bad matching legible.

**Q8. Does a known-good set trigger hashing on its own?**
No. Only a known-bad set drives hashing. A known-good set alone would mean hashing everything to
prove it is boring.

**Q9. What is YARA used for?**
Rule-based content matching on the residue that hash matching cannot resolve — because a hash matches
one exact file and a rule matches a family.

**Q10. Why the YARA CLI rather than the library?**
Process isolation against hostile input, and the same reasoning that chose a child process for OCR.

**Q11. What happens if the YARA binary is missing or quarantined?**
It is a disclosed skip. An analyzer throwing must not take down the run.

**Q12. What is the crypto address watchlist?**
Operator-supplied lists of addresses of interest, matched against every extracted address, with
severity carried by the list.

**Q13. How are sidecar list severities expressed?**
By filename convention — a suffix on the file naming the severity, and a suffix marking substring
rather than whole-word keyword matching.

**Q14. Why encode it in the filename?**
Because it needs no parser, no schema and no build. An operator drops a file on the stick and it
takes effect.

**Q15. What does the operating-system artefact risk analyzer do?**
It applies risk rules over the parsed artefact facts — non-standard paths, execution from temporary
locations, unusual-hours activity, unsigned binaries.

**Q16. What is unusual-hours activity?**
Activity whose timestamps fall outside the machine's own established pattern of use, which is a
behavioural rather than a content signal.

**Q17. Why is "executed from temp" a risk indicator rather than a score?**
Because it is a decoded fact about the artefact. The scoring is a separate decision made by the
analyzer layer, and the distinction is enforced.

**Q18. What is the machine posture analyzer?**
The correlation pass that produces an overall characterisation of the machine from everything else
that was found.

**Q19. What is a duplicate MAC address finding?**
Two interfaces or hosts presenting the same hardware address, which indicates spoofing or a virtual
network configuration worth explaining.

**Q20. What is the executable download finding?**
A downloaded file that is an executable, correlated from download provenance and file classification —
the classic initial-access artefact.

**Q21. What is a C2 endpoint match?**
A network endpoint matching operator-supplied command-and-control indicator data.

**Q22. Why is severity assigned by state rather than by match alone?**
Because a match on a dormant artefact and a match on an established connection are different urgencies,
and collapsing them would make Critical meaningless.

**Q23. What is the binary integrity scan?**
Hashing binaries in stock locations to detect tampering, which is why those locations are excluded
from noise filtering but not from hashing.

**Q24. How is noise classified?**
By a classifier that never removes a fact: it stamps a noise class and a reason, and the report hides
those rows behind a one-click toggle that states the count.

**Q25. Why is the count on the toggle?**
Because a filter that hides rows silently is a filter that lies about the size of the result. The
filter announces itself.

**Q26. What is the staleness option?**
Facts older than a chosen number of days are classified stale so the report hides them behind the same
toggle. It never drops anything.

**Q27. Why is staleness off by default?**
Because an age cutoff running on every scan would quietly hide the historic tail that possession cases
rely on.

**Q28. Can an analyzer touch the target?**
No, by construction. It has no target access in its interface.

**Q29. What happens if an analyzer throws?**
It is contained and disclosed, exactly like a collector, and the remaining analyzers still run.

**Q30. Are analyzer findings visible to other analyzers?**
No. Every analyzer sees the same immutable snapshot of collector facts.

**Q31. Why is that restriction valuable?**
Because it makes ordering irrelevant and stops a chain of inferences building on an inference.

**Q32. How does an examiner audit a severity?**
The finding states the rule that promoted it. The facts file holds the underlying fact. The rule
lives in one analyzer.

**Q33. What is the report's Critical Hits view?**
An always-on, automatic, severity-scoped view that gathers the highest-severity findings in one place
ahead of the optional search views.

**Q34. What is the Malware Detection view?**
A gathering of the pipeline's findings, which are collected by the file-type module and the keyword
and hash analyzer and filed under both — so "did you find malware" has one place to look rather than
three.

**Q35. Why present it by capability name rather than by module?**
Because an investigator arrives looking for malware detection, not for "fingerprint every file"
buried inside a module called File Types. That was developer language.

---

## R. The report and the interface

**R1. What does a scan produce?**
Three files in the output folder: the HTML report, `facts.json`, and `footprint.json` — plus carved
bodies, memory images or a search index where those were requested.

**R2. What is `facts.json`?**
The complete, untruncated evidentiary record. The report is generated from it, so the report can be
regenerated and audited against it.

**R3. Why does the report have a fact cap when the facts file does not?**
Because a browser rendering half a million rows is unusable. The cap is a rendering budget, it is
disclosed per table when it bites, and it never touches the facts file.

**R4. How is the report structured?**
A dashboard, a modules overview, a per-module dashboard, a view per sub-artefact, Critical Hits,
Malware Detection, Filter Search and Scan Integrity — in that order in both the sidebar and the print
output.

**R5. What is Filter Search?**
A cross-module search: one term, one unified list of every collected fact matching it, across every
module and sub-artefact.

**R6. How does it differ from a table's own search box?**
The table search narrows one sub-artefact. Filter Search spans all of them, and can be scoped to one
module across all of its sub-artefacts.

**R7. What is smart match?**
An offline stemmer plus a curated domain thesaurus that expands each term, with every expansion
disclosed so a non-literal hit stays explainable.

**R8. Why disclose the expansions?**
Because a hit the operator cannot explain is a hit they cannot testify to.

**R9. Does Filter Search reach document bodies?**
No. It is metadata only, by design. Document interiors are the content index's job.

**R10. What is temporal clustering in the tables?**
A visible break drawn where consecutive rows are separated by more than an hour, so a wall of
timestamps reads as the handful of activity sessions it actually is.

**R11. What guards it against being noise?**
A minimum cluster size — a break must leave at least five rows on either side. Without that, a table
whose rows are all days apart got a rule between almost every pair.

**R12. Why does a break name the column it measured?**
Because a break that claims to measure activity while measuring file creation is a false statement in
an evidence document. It says which timestamp it read.

**R13. What is the noise toggle?**
A one-click control that reveals the facts classified as system noise, labelled with their count.

**R14. Is anything hidden from `facts.json`?**
No. Everything collected is in it, including everything the report hides by default.

**R15. What is the Scan Integrity view?**
The footprint log rendered for a reader: what the scan spawned, read with privilege, emitted, skipped
and disclosed.

**R16. Are exports masked?**
The on-screen report masks nothing — an investigator must see every field in cleartext. The CSV and
JSON export paths mask credential-shaped fields only, never extracted text and never PII.

**R17. Why mask on export but not on screen?**
Because an export leaves the examiner's control, and a Wi-Fi key in a spreadsheet that gets emailed is
a different risk from one on the examiner's screen.

**R18. How is the report protected against injection from target data?**
Every data-derived value goes through text-content assignment, never HTML assignment. There is one
chokepoint, and every field from a seized device — application names, network names, log lines — goes
through it.

**R19. Why does that matter concretely?**
Because a suspect can name a file with markup, and a report that renders it has executed the suspect's
content inside the examiner's browser.

**R20. What is the design system?**
A single locked dark theme with a fixed severity palette, defined in one document that governs both
the desktop application and the report.

**R21. Why lock it?**
Because severity colours that differ between a badge and a chart segment are a correctness problem,
not a taste problem.

**R22. Why is blur restricted to static chrome?**
Because re-rasterizing a blur on every frame of a live-updating surface is expensive. Anything that
updates during a scan uses a solid fill.

**R23. Why must progress be genuinely indeterminate?**
Because the item count is not known up front, and a percentage implying a known total is a lie the
operator will plan around.

**R24. How does the live scan screen show progress then?**
Real counts, the module currently running, and the directory or file it is on right now — with facts
appearing in the grid as they are collected rather than in a lump at the end.

**R25. Why did that need fixing?**
Because facts used to reach the store only when a module returned, so a module that ran for an hour
left the counters frozen for an hour and then jumped. That is indistinguishable from a hung scan.

**R26. What are the five wizard screens?**
Case setup, operating system and scope, modules, live scan, and result handoff.

**R27. Why is the case number mandatory?**
Because an unattributed report is not an exhibit.

**R28. What does the module screen state before a scan?**
Which reference data resolved, whether the run is elevated — stated in both directions — and what the
current malware-detection choice will cost in time.

**R29. Why state elevation in both directions?**
Because an absent warning is not a confirmation. An operator who elevates and sees nothing cannot
tell "it worked" from "the check is broken".

**R30. What are the fonts and why are they embedded?**
A self-hosted sans and monospace pair, embedded as resources. Declaring a font without confirming it
loads was a real bug in a prior build, and a report that fetches a font is a report that phones home.

---

## S. Deployment, licensing and administration

**S1. How is the tool distributed?**
Per-platform self-contained single binaries, published for Windows x64, macOS on both architectures,
and Linux x64.

**S2. Why not one universal binary?**
Because a runtime-detecting universal binary means shipping every platform's native payload
everywhere, and it complicates signing.

**S3. What is on the tool media?**
The binary, the licence file, and the sidecar reference data.

**S4. How does licensing work?**
Offline and USB-bound: a device fingerprint derived from the storage-media controller serial, salted
and hashed, plus an Ed25519 signature over a licence file verified against a public key embedded in
the binary.

**S5. Why USB-bound rather than machine-bound?**
Because the tool travels between target machines by design. Binding to the target would be
nonsensical; binding to the media is the natural unit.

**S6. What else does the licence gate cover?**
A signed acquirer manifest that is verified before any memory acquirer executes. The tool does not
hash itself at launch: a signed executable cannot carry its own hash, so its tamper evidence is left to
operating-system code signing.

**S7. Where does the gate fail closed?**
At two independent sites: the CLI at launch, and again in the scan runner before it creates the output
folder.

**S8. Why check twice?**
Because a code path that skips the launch gate still has to pass the second one. There is no cached
boolean to patch.

**S9. Is there a free or degraded tier?**
No. A caller that forgets the licence argument runs nothing, never everything.

**S10. How is entitlement filtering done?**
In the registry, composed with operating-system gating. It is never a per-fact tier check scattered
through module code.

**S11. Why are Lab tiers separate module ids rather than flags?**
Precisely so entitlement stays a registry concern. A flag inside a module would put the licence check
inside the parser.

**S12. Is the entitlement re-verified per module?**
Yes — a second cryptographic check at dispatch that re-derives the key and re-runs the decryption for
that module id. A non-entitled module is skipped and disclosed.

**S13. What are the stated limitations of the licensing model?**
Clock rollback is detected, not prevented. A licensed attacker can memory-dump their own valid
install. A spoofed known-legitimate serial remains possible.

**S14. Why publish those?**
Because it is never described as tamper-proof, and a security claim that overreaches is the one a
reviewer will attack.

**S15. What is the release guard?**
A build-time check that refuses to publish a release carrying the committed development trust anchor,
whose private half is in the repository.

**S16. Why is that necessary?**
Because shipping it would let anyone forge a licence, a tier entitlement or an acquirer manifest.

**S17. Where does the real signing happen?**
On an offline signing station, which regenerates the anchor set and replaces the committed
placeholders.

**S18. How is the sidecar provisioned?**
By copying reference folders onto the media. There is a provisioning script, and the interface states
which sets resolved before a scan starts.

**S19. Why show that before the scan rather than after?**
Because a stick missing its hashsets scans perfectly happily and reports nothing about malware, and
the operator finds out from a report with no hits.

**S20. What reference data can an operator supply?**
Keyword lists, regex lists, known-bad and known-good hashsets, YARA rules, crypto address watchlists,
indicator lists, MAC vendor data, OCR language models, scan templates, and the encryptor dictionary.

**S21. Does the tool ship with hashsets?**
It ships with the structure and some baseline sets. Operational hashsets are the deploying
organisation's, because they are jurisdiction and case specific.

**S22. How is the tool updated?**
A new binary on the media. There is no auto-update, because an auto-updating forensic tool changes
under you between cases.

**S23. What is required to run elevated?**
Administrator on Windows, root on macOS and Linux. A launcher script handles the macOS and Linux case
and explains what it is doing.

**S24. Why does the launcher build as the user and elevate only the launch?**
Because building as root leaves root-owned artefacts in the working tree and breaks every subsequent
ordinary build.

**S25. What is the Full Disk Access requirement on macOS?**
Separate from root, and root does not grant it. It is granted to the responsible process — in
practice, the terminal or application that launched the tool.

---

## T. Legal, procedural and evidentiary

**T1. What makes digital evidence admissible in general terms?**
Authenticity, integrity, relevance and a reliable process — the specifics of which are set by the
jurisdiction, not by the tool.

**T2. How does the tool support authenticity?**
A mandatory case number written into every output, hashes on every exported artefact, and a complete
facts record the report can be checked against.

**T3. How does it support integrity?**
By never writing to the target, never mutating modification or change times, and disclosing every side
effect it does cause.

**T4. What is chain of custody, in one line?**
The documented, unbroken record of who had the evidence, when, and what they did to it.

**T5. Where does a triage tool sit in that chain?**
At the very start, which is why what it does and does not touch must be recorded rather than assumed.

**T6. What is the significance of hashing an artefact twice?**
Both SHA-256 and MD5 are emitted because different downstream systems and reference sets use
different algorithms, and matching against a legacy set should not require re-hashing.

**T7. Is MD5 not broken?**
For collision resistance, yes, and it is not relied on for integrity. It is present for
interoperability with existing reference sets, alongside SHA-256.

**T8. What is the tool's position on interpretation?**
It reports facts and states which rule promoted a finding. The interpretation, and the testimony,
belong to the examiner.

**T9. Why does that distinction matter in the witness box?**
Because an examiner who cannot explain why a row is red is an examiner whose report can be excluded.

**T10. What should an examiner be able to say about any red row?**
Which artefact it came from, which rule promoted it, and what the underlying fact is — all three of
which are in the exhibit.

**T11. What is the "absence is not clearance" principle?**
That the report must never let a gap look like a negative finding. Skipped files are named, unreadable
files are reported, and unprovisioned capabilities are disclosed.

**T12. Where is that principle visible in the output?**
In the coverage-gap rows, the size-cap disclosures, the per-artefact privilege notes and the Scan
Integrity view.

**T13. What are the risks of running any tool on a live suspect machine?**
Modification of volatile state simply by observing it, residue from execution, and the possibility of
triggering something the suspect configured. The mitigation is disclosure and minimal interaction.

**T14. Why run on the live machine at all given those risks?**
Because the alternative — power down first — destroys strictly more evidence, including the encryption
state that may make everything else unreadable.

**T15. What should an officer record independently of the tool?**
The physical scene, the machine state on arrival, who was present, and the time of each action. The
tool records what it did; it cannot record what the room looked like.

**T16. Does the tool make any decision for the officer?**
No. It surfaces state. Whether to pull the plug, seize, or image is a human decision informed by it.

**T17. What is the privacy exposure of a triage scan?**
It reads a person's data, by definition, including material outside the warrant's subject. The
screenshot capture is opt-in for exactly that reason.

**T18. How is that limited?**
By scoping — modules, volumes and folders are chosen before the scan — and by the fact that content
extraction is Lab-Mode-only and separately opt-in.

**T19. Is data ever transmitted anywhere?**
No, unless the operator explicitly enables the public-IP lookup or reverse DNS, both of which are
disclosed and off by default.

**T20. What about the reverse DNS privacy implication specifically?**
Each lookup goes through the target's own resolver, so the suspect's infrastructure can log which
addresses the examiner was interested in. That is stated in the flag's own description.

**T21. What is the retention story for the output?**
The output folder is the only persistent artefact and is under the examiner's control. The tool keeps
nothing.

**T22. Is anything cached between runs?**
No. The store is in-memory and temp-scoped and is wiped on exit.

**T23. What happens to scratch files?**
They are written off-target and purged recursively on exit, and a failed purge is disclosed with the
residual path.

**T24. Can two examiners reproduce the same result?**
Given the same target state, the same sidecar and the same options, yes — and the options are recorded
in the report so they can be repeated.

**T25. Why does recording the options matter?**
Because a result produced with a different scope is a different result, and "we ran it" is not a
reproducible statement.

---

## U. Performance and scale

**U1. What is the performance target?**
The tier-one class: a large volume triaged in minutes for the live pass, with the deep passes free to
take as long as they need in the lab.

**U2. How is that achieved?**
By targeted enumeration of the locations that matter rather than sequential full-disk crawls, and by
parallelising the walks across cores.

**U3. Why is targeted enumeration faster than a crawl?**
Because artefact locations are known. Reading twenty known paths beats walking two million files to
find them.

**U4. Where is parallelism used?**
Across walk targets in the file-type engine, across candidates in content extraction, and across
independent per-artefact work generally.

**U5. What bounds memory?**
Facts are dropped from the collector's own list as soon as they are stored, and the identity set used
for live publication is cleared per module.

**U6. Why does that matter concretely?**
Because an asynchronous method hoists locals into fields that are not liveness-tracked, so without it
the previous collector's output stays rooted while the next one runs — and one filesystem timeline
walk alone is hundreds of thousands of facts.

**U7. What is the cost of the live fact publication?**
One additional set insertion per fact and a lock around the store write. It is negligible beside the
parsing.

**U8. Why is the report paginated?**
Because building every row of every table up front produced hundreds of thousands of DOM nodes before
the page could paint, long enough for a browser to offer to kill the tab.

**U9. What is lazy view building?**
A view's content is built the first time it is navigated to, with the rest filled in during idle time,
and a print handler that guarantees completeness for the printed exhibit.

**U10. Why does the live scan poll rather than push?**
Because pushing a UI callback per progress event queued around a hundred thousand callbacks that took
minutes to drain — the application became unusable and completion never surfaced.

**U11. What is the poll interval?**
About two and a half times a second, which is fast enough to read as live and slow enough to cost
nothing.

**U12. Why is the activity log rationed?**
Because a content sweep changes activity once per file. The headline updates at full rate; only the
written log is rationed.

**U13. What is the largest scan measured?**
A whole-volume macOS Lab sweep producing tens of thousands of content-extraction facts alongside the
full artefact set.

**U14. What was learned from it?**
That a flat candidate cap silently decided which evidence was seen, and that ordering the walk by
investigative value matters more than the cap did.

**U15. Where is the remaining performance ceiling?**
Carving, which must read every byte, and widened hashing, which must read every file. Both are Lab
work by design and both now report position rather than looking stalled.

---

## V. The command line

**V1. What is the basic invocation?**
A scan command taking a module or template, a target, an output directory, a case number and a
licence.

**V2. Which arguments are mandatory?**
Target, output, case number and licence. There is no default for the last two.

**V3. Can several modules run in one scan?**
Yes, as a comma-separated list, or every module the registry exposes for the host.

**V4. What is the template alternative?**
A named profile that expands to the same inputs, mutually exclusive with naming modules directly.

**V5. What happens to a template-named module that is not entitled or not supported?**
It is skipped and disclosed, never a hard failure of the whole run.

**V6. What does the filter command do?**
Post-scan curation over a completed run's facts, the command-line counterpart of the report's Filter
Search.

**V7. What does the search command do?**
Opens a saved content index and searches the extracted document text.

**V8. What are the licence subcommands?**
Provisioning operations — key generation, issuing and acquirer re-signing. They are command-line only,
because they are provisioning rather than examination.

**V9. Why are they not in the interface?**
Because they belong to the organisation that runs the signing station, not to the officer holding the
stick.

**V10. How does the CLI report progress?**
One line per genuine change, naming the module and its current activity with real counts — deduped, so
a per-file sweep does not produce a scrolling wall of identical text.

---

## W. Honest ceilings — know these cold

**W1. What is the single biggest limitation of the whole product?**
It is a triage tool. It generates leads and preserves volatile state; it does not replace a full
forensic examination.

**W2. Can it decrypt anything?**
No. It detects encryption state and can read a recovery key the operating system already holds. It
breaks nothing.

**W3. Can it recover a file that has been overwritten?**
No. Nothing can. Carving recovers what has not yet been reused.

**W4. Can it prove who was at the keyboard?**
No. It can attribute activity to an account and a session type. Attributing an account to a person is
an investigative matter.

**W5. What does it not do on macOS?**
It cannot scan for visible Wi-Fi networks without writing a privacy authorization record to the
target, so it does not. It cannot read TCC-protected data without Full Disk Access, root or not.

**W6. What does it not do on Windows?**
Volume Shadow Copy enumeration through the catalog is unreliable on real hosts and is recorded as a
known blocker rather than claimed.

**W7. What does it not do on Linux?**
It reads the on-disk structures the distribution keeps. A machine configured to log nothing leaves
correspondingly little.

**W8. What are the size and count caps?**
A 500 MB per-file hashing cap, a per-directory-group match cap, a carve file-count and byte budget, a
per-PDF OCR page cap, and a report rendering budget. Each is disclosed when it bites.

**W9. Is there still a cap on content extraction candidates?**
No. It was removed, because a cap that silently decides which evidence a scan sees is worse than a
slow scan.

**W10. What is the residual risk on the extraction deadline?**
An abandoned synchronous parse may keep a worker thread busy until process exit. The scan continues;
the residue is documented.

**W11. What can a determined suspect do to defeat it?**
Full-disk encryption with the machine powered down, an anti-forensics tool that wipes free space, or
doing the work on a machine you never seize. Triage does not solve those; nothing does.

**W12. Does the tool detect anti-forensics?**
It reports the artefacts of it — wiped free space patterns, encryption tooling, cleared logs,
selective history deletion — which are themselves often probative.

**W13. What is the OCR accuracy?**
It depends entirely on the source image. On the bundled corpus it ranges from the low forties on a
difficult non-Latin script to the mid nineties on clean printed text. The confidence is reported per
file.

**W14. Why report confidence per file?**
Because a low-confidence transcription is a lead to look at the original image, not a quotation.

**W15. What happens with a script you have no language model for?**
It is transcribed unreliably or not at all, and the report says which language set was used.

**W16. Is the noise filtering ever wrong?**
It can be, which is why the hard-exclude list is restricted to operating-system operational data and
everything in a suspect-accessible location is classified and hidden rather than dropped.

**W17. What happens if an operator disagrees with an exclusion?**
Pointing the target directly at an excluded tree turns the exclusion off for that run, with no flag to
discover.

**W18. Why is that override designed that way?**
Because an investigator who suspects a stock directory must be able to reach it, and naming it
explicitly is an unambiguous statement of intent.

**W19. What is the state of macOS noise reduction?**
The systematic pass has been completed for Linux and Windows. macOS is the next phase and is not yet
done, which is why some macOS trees are still noisier than they will be.

**W20. Why say that out loud?**
Because someone will notice, and a known-and-scheduled gap is a completely different thing from an
unnoticed one.

**W21. What is not yet built?**
The gaps are tracked in the repository with an explicit priority order. Nothing in this document
describes a capability that does not exist.

**W22. What is the biggest risk to the project?**
The same as any forensic tool: that a silent failure produces an empty result that is read as a
finding. Every process rule here — real-host verification, tripwire tests, coverage-gap reporting,
both-directions status — exists to attack that one risk.

**W23. How would you know if that happened again tomorrow?**
Because the collector would fail its real-host verification, or its tripwire test would fail when no
candidate path resolved, or the report would show a coverage gap rather than a blank.

**W24. What would you change if you started again?**
The separation of collection from scoring, the footprint log and the Gateway Review process would all
stay. The thing that cost the most to learn was that automated tests cannot distinguish a broken
collector from an empty one — that would be designed in from the first module rather than the
fortieth.

**W25. What is the one sentence you want a reviewer to leave with?**
That every claim this tool makes is checkable against something it wrote down, and every limit it has
is stated in the exhibit rather than discovered later.
