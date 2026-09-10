# ForenSight — Demo Q&A

Questions a senior official is likely to ask in the room, immediately after the ten-minute
walkthrough. Answers are written to be **said out loud**, not read. Each one leads with the direct
answer, then the reason, then the limit — in that order, because that is the order that builds trust
with someone whose job is to find the hole in your story.

**The single rule for this room: never oversell a limit.** Every honest ceiling in this document is
a ceiling the product already discloses in writing, in the report. Saying it out loud costs you
nothing and buys you everything.

---

## 1. Money, scope and procurement

**Q: Why should we buy this instead of Magnet OUTRIDER / a Cellebrite kit / EnCase?**
Those are excellent tools and we are not replacing them. OUTRIDER is the closest analog, and it is
Windows-only. Our differences that matter operationally: we run natively on Windows, macOS and Linux
from the same stick; we produce a single self-contained HTML exhibit that opens on any machine with
no reader software and no network; and every scan ships a footprint log that states in writing every
side effect the tool caused on the seized machine. For a lab already invested in EnCase or FTK, we
are the thing you run in the first fifteen minutes on scene, before the imaging decision.

**Q: What does it cost to run per case?**
Nothing per case. Licensing is per USB device, offline, and there is no per-scan or per-seat charge
and no cloud component to meter. The recurring cost is the operator's time and the sidecar reference
data you choose to maintain — hashsets, YARA rules, keyword lists.

**Q: How long to train an officer on it?**
The GUI is five screens in a fixed order: case setup, scope, modules, scan, result. An officer who
has done one supervised run can do the second alone. The CLI is for lab staff and for scripted or
repeated work; every GUI action maps to a CLI invocation of the same registry, so nothing is
learnable only in one of the two.

**Q: What happens when you leave / this is one person's project?**
Everything that governs the design is written down and checked into the repository — a master
architecture document, a design-system document, forty-two Gateway Reviews recording why each module
exists and which options were rejected, per-module reference docs, and a test suite of over 2,700
tests that includes a dedicated forensic-integrity suite. A new engineer's onboarding is reading, not
archaeology.

---

## 2. Legal defensibility — the questions that decide whether it is usable in court

**Q: Will this survive a defence challenge?**
The three things a defence attacks are: did the tool alter the evidence, can the result be
reproduced, and can the analyst explain how a conclusion was reached. We answer all three
structurally. The tool never writes to the target. Every run emits `facts.json`, the complete
untruncated evidentiary record, alongside the report — so the report can be regenerated and audited
against it. And severity is computed only in an analyzer layer that is separate from collection, so
"why is this flagged High" has a specific, citable answer rather than a black box.

**Q: How do I prove in court it did not modify the seized machine?**
Two ways. First, the design: read-only file access, no writes outside the operator-named output
folder, and a test suite that asserts a scan leaves no new file anywhere on the system and does not
mutate access, modification or change timestamps on the artefacts it reads. Second, the disclosure:
`footprint.json` records every side effect — every child process spawned, every privileged read,
every network emission — and the report renders it as a Scan Integrity view. We disclose rather than
claim.

**Q: Does merely running it leave traces on the suspect machine?**
Yes, and we say so in the report rather than pretending otherwise. Running any executable on a live
Windows machine can create Prefetch and USB device records; on macOS and Linux, reading a file can
update its access time. We document these in the footprint log, per artefact. A tool that claims a
literal zero footprint on a live machine is either not telling you the truth or is not reading
anything.

**Q: What is the chain of custody story?**
The case number is mandatory — the CLI refuses to scan without `--case-number` and the GUI will not
advance past the first screen without one. It is written into the report and the facts file. Carved
and exported artefacts are hashed with both SHA-256 and MD5. The output folder is the only thing the
run creates, and it is self-contained.

**Q: Can an operator tamper with the report to fake a finding?**
Anyone with a text editor can edit any HTML file, ours included, and we do not claim otherwise. What
we provide is the ability to detect it: the report is generated from `facts.json`, so a report that
disagrees with its own facts file is demonstrably altered. If you need cryptographic sealing of the
exhibit at generation time, that is a well-defined addition rather than a redesign.

**Q: Is it admissible?**
Admissibility is decided by your courts, not by us. What we can say is that the tool is built to the
things admissibility usually turns on: it does not alter the evidence, it discloses what it does, its
output is reproducible from a preserved record, and its reasoning is separable and inspectable.

---

## 3. Accuracy and trust in the result

**Q: What is your false-positive rate?**
We deliberately do not publish a single number, because it would be dishonest — it depends entirely
on the reference data you load. What we do instead is make every finding explain itself: a High
severity row states which rule promoted it and why. And the one place we are strict is checksummed
promotion — a credit card number, a Bitcoin address or an Ethereum address is only promoted from
Medium to High if it passes its own checksum, Luhn or Base58Check or EIP-55. A shape match alone
stays Medium. That eliminates the largest category of false positive in this class of tool.

**Q: What if it finds nothing? How do I know it worked?**
This is the question we designed hardest against, because "found nothing" and "was broken" look
identical in a triage tool. Three answers. The report distinguishes "I read this and there was
nothing" from "I could not read this" and reports the second as a coverage gap. The footprint log
records what was skipped and why. And the live scan screen names the module and the exact directory
or file it is on, so a scan that is working looks different from one that is not.

**Q: Can it miss things?**
Yes, and the report names where. Live Triage deliberately does not open document bodies — that is
Lab Mode. Files over 500 MB are not hashed, and each one is named in the report rather than silently
skipped. On macOS, artefacts behind Full Disk Access are unreadable without that grant and the report
says so per artefact. The design principle is that an absence is never allowed to look like a
clearance.

**Q: What if the suspect used something you do not support?**
Then that artefact is absent, and the report does not claim otherwise. We would rather report a gap
than guess. Adding a new artefact family is a defined process — it needs its own Gateway Review
before a line of code is written, which is why the coverage that exists is coverage we can defend.

---

## 4. Operational questions

**Q: How long does a scan take?**
Live Triage on-scene is minutes — it reads metadata and high-value locations only. Lab Mode is
deliberately open-ended: it opens document bodies, runs OCR, and can carve unallocated space, which
on a full disk is hours. That is why they are two separate modes rather than a single slider, and why
the option that widens fingerprinting to every readable file states on the screen that it takes hours
and belongs at headquarters, not at the scene.

**Q: Does it need internet?**
No, and it is built so it cannot accidentally need it. The report has no CDN links, no web fonts, no
external requests of any kind. Licensing is offline. The only outbound request the tool can ever make
is a public-IP lookup, and it is off by default, opt-in by an explicit flag, and recorded in the
footprint log when it is deliberately not made.

**Q: Does it need administrator rights?**
Yes, and it now tells you when it does not have them. Several artefacts are root-readable only — on
macOS, saved Wi-Fi connection history is one. Run unprivileged, those come back empty, which reads as
"this machine never connected to anything" rather than "this run could not see it". The Modules
screen states which of the two you are in, in both directions.

**Q: What about encrypted disks — is it useless against BitLocker or FileVault?**
No, but be precise about what it does. It detects and reports full-disk encryption state as a
Critical finding, because on scene that is the single most important thing to know before you power
down. On Windows it can, as an explicit opt-in, read a BitLocker recovery key the OS already holds.
It does not break encryption, and nobody's tool does.

**Q: Can it run on a machine that is already powered off?**
Not as a live scan — that is the point of on-scene triage: you run it while the machine is on,
because volatile state disappears at power-down. For a powered-off machine you are in imaging
territory, and the Lab Mode side of ForenSight is built to run against what you recover.

---

## 5. The questions that are really about risk

**Q: What happens if it crashes mid-scan on a seized machine?**
Nothing is lost that was already found, and nothing on the target is touched. Fault isolation is
three levels deep: a single sub-artefact failing costs that sub-artefact, a tier failing costs that
tier, a whole module failing costs that module — each recorded in the footprint log with the
exception type. The rest of the scan continues.

**Q: What if the operator hits Cancel?**
The scan stops and no report is generated for that run, but a partial footprint log is written so the
record of what the tool did before the cancellation still exists. Cancellation is cooperative, so
there is a short delay while the running module reaches its next checkpoint — the screen says so
explicitly rather than looking frozen.

**Q: Could this be used to plant evidence?**
The tool writes only to the output folder you name, and it cannot write to the target at all. It has
no capability to modify the seized machine. The larger answer is procedural rather than technical:
the same is true of every forensic tool, and the safeguard is chain of custody, not software.

**Q: Is the tool itself a security risk on a hostile machine?**
We treat every byte read from the target as hostile input. Document parsing runs under a per-file
wall-clock deadline so one crafted file cannot stall a scan. External binaries are hashed and logged
before they are executed, and are invoked with argument arrays rather than shell strings, so there is
no command-injection surface from a suspect-controlled filename.

---

## 6. If you are asked something you do not know

Say this, and mean it:

> "I do not want to guess at that in this room. It is written down — let me check the module's
> reference document and come back to you with the exact answer today."

That answer is stronger than a confident wrong one, and with this product it is also true: the
per-module behaviour, its algorithm and its disclosed ceilings are all in `docs/`.
