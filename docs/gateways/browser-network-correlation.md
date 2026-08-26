# Gateway Review #23 — Browser/Network Temporal Correlation

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate
> **Module:** `analyzers.networkcorrelation` (proposed, OS-agnostic analyzer — Planning.md §6)
> **Status:** ❌ **DECLINED 2026-08-26 by the user — this module will NOT be built.** No code was
> written and none is to be written. The review is retained because its §4 findings are measured
> facts about the platforms (macOS retains no usable connection log; SSID/BSSID are redacted in the
> unified log; the persistent stores record join *instants*, not intervals) that are worth not
> re-discovering. Do not re-open this as a feature request without new evidence that one of those
> findings has changed.
> **Ask:** correlate browser artifact timestamps (`created_utc` on cookies, `visit_time_utc` on
> history, `searched_at_utc` on search terms) against network-presence records (saved Wi-Fi
> first/last-connected, ARP, IP config) to answer *"which network was this machine on when this
> cookie was created?"* — as an approximate location/network-attribution signal.
>
> **Inherits, does not re-argue:** analyzers-never-touch-the-target (`IAnalyzerModule`,
> `AnalysisContext` has no `TargetPath` by construction), collectors-emit-facts-only, read-only +
> no-timestamp-mutation (Planning.md §3–4), offline-first, honest footprint disclosure,
> `elevated-only`, `no module redundancy`.

---

## 0. Framing — this module is technically trivial and evidentially dangerous

Every other gateway in this folder spends most of its length on *acquisition*: how to get bytes off a
target without mutating it. This one has none of that problem. `AnalysisContext.Facts` already holds
every browser fact and every Wi-Fi fact from the same run. The join is an in-memory sort-merge over a
few thousand rows — call it 150 lines, sub-millisecond, **zero additional target access, zero
additional footprint.** By the usual measures of this codebase it is the cheapest module ever
proposed.

That is precisely why it needs the hardest gateway. The cost of this module is not CPU or footprint.
It is that it manufactures an **inference** — a claim about where a machine was — out of two fact
sets that were never designed to support one, and renders it in a report that goes to court. The only
question worth arguing here is: **what interval does the OS actually record, and is it narrow enough
to place a timestamp inside it?**

Section 4 answers that with measurements from the real host, and the answer decides the module.

---

## 1. Industry Standard — how tier-one tools present network-vs-artifact correlation

**Magnet AXIOM — Timeline and Connections.** AXIOM is the closest thing to a real product answer.
Its **Timeline** explorer merges every parsed artifact onto one chronological axis, which puts Wi-Fi
connection artifacts and browser artifacts on the same ruler and lets the examiner read the adjacency
themselves. Its **Connections** feature draws relationships *between artifacts* — a file to the
download that produced it, a URL to the cache entry — and its **World Map / geolocation filter**
plots artifacts that carry coordinates. Three things about that are load-bearing for us:

- Timeline **juxtaposes**; it does not assert. AXIOM does not emit "this cookie was created on
  network X". It puts both rows next to each other and the examiner draws the line, on the record,
  under their own name.
- The geolocation filter operates on artifacts that **already contain coordinates** — EXIF, Google
  Maps history, `Find My`, cell-tower records, app location caches. It is a filter over existing
  lat/long, not a resolver that turns a network name into a place.
- Magnet's own geolocation and Animated-Maps material is overwhelmingly **mobile-device** work.
  Phones carry a continuous, timestamped location record; desktops do not. The desktop half of
  "where was this machine" in AXIOM is largely the raw Wi-Fi profile artifact, presented as-is.

**Cellebrite (Inspector / Physical Analyzer).** Same split, more starkly. Physical Analyzer's
location analytics — `Locations`, project timeline, common-location clustering — are a mobile
capability built on iOS/Android location databases that log continuously with coordinates. On the
desktop side, Inspector parses `com.apple.wifi.known-networks.plist` and presents the saved-network
records as an artifact table. It does not build a residency timeline from them.

**Griffeye Analyze.** Media-centric. Its geolocation is EXIF GPS on images and video, clustered onto
a map. It has no network-presence concept at all; Wi-Fi is simply not in its artifact model.

**FTK / EnCase.** Both parse the underlying stores — Windows `NetworkList` registry profiles, the
`Microsoft-Windows-WLAN-AutoConfig/Operational` event log, macOS network plists — and both have
timeline views that will happily show those events beside browser events. Neither ships a correlation
engine that produces a network-attribution verdict. In both, this is examiner work performed in a
timeline view, usually after full-image processing, and written up by a human who can be
cross-examined on the reasoning.

**Net industry pattern, stated honestly:** the tier-one answer to this question is **a shared
timeline axis and a human**, not an automated attribution. Nobody in this list ships a feature that
takes a browser timestamp and returns a network name as a finding. The one place automation does
appear — map-plotted movement — runs on mobile artifacts that carry coordinates natively, which is a
different problem with a different data source. **This is lab/full-image work, and it is manual.**

---

## 2. Open-Source Baseline

**plaso / log2timeline.** The reference implementation of the shared-axis approach, and the closest
open-source analog to what is being proposed. plaso normalizes timestamped events from filesystem
metadata, registry, EVTX, browser history, and application logs into one super-timeline. Critically,
plaso's job ends at **normalize and merge** — `psort` filters and sorts, it does not infer. plaso
would place a WLAN 8001 connect event and a Chrome `visits` row adjacent in the output; interpreting
that adjacency is left entirely to the analyst. That division is the honest one and it is the one
this review ends up recommending.

**Autopsy Timeline.** Same posture: a visual, filterable merge of file-system and artifact events.
Correlation is a UI affordance (zoom, filter, cluster), never an emitted conclusion.

**AutoMacTC / UAC — `airport` and known-networks parsing.** Both collect the macOS network stores.
AutoMacTC reads the preference plists directly; UAC's YAML definitions copy them and shell to
`networksetup`/`system_profiler`. **Both stop at extraction.** Neither correlates, and neither claims
a location. ForenSight is already ahead of both here: `MacWifiKnownNetworks` parses more per-network
history out of the modern known-networks store than either project does.

**WiGLE-style BSSID → location lookup.** This is the mechanism that would turn a network name into an
actual place: submit an access point's BSSID to a wardriving database (WiGLE) or a commercial WPS
(Apple/Google location services) and receive coordinates. It is the technique behind essentially all
credible "geolocate a device by its Wi-Fi" research — including the 2024 Rye/Levin work that mapped
hundreds of millions of APs through Apple's WPS.

**It is barred here, twice over, and neither bar is negotiable:**

1. **Offline-first (Planning.md §3, CLAUDE.md).** WiGLE and every WPS are network calls. Gateway #1
   already litigated this exact point and locked the answer: the external-IP probe — one HTTPS GET —
   was demoted to opt-in-off specifically because *"it fires from the seized machine… it lands in the
   suspect's own network logs."* A BSSID geolocation lookup is that same violation, once per network,
   from the evidence machine, with the suspect's own AP identifiers as the payload. It is strictly
   worse than the probe that was already switched off.
2. **We usually do not have the input.** On macOS, verified in this codebase: Apple no longer retains
   a `BSSIDList` per known network, so `MacWifiKnownNetworks.ReadBssid` returns null on the real host
   and the `bssid` column is empty. Windows does better — `NetworkList\Signatures` retains a
   `DefaultGatewayMac` and WLAN-AutoConfig 8001 carries the AP BSSID — but the offline bar applies
   regardless.

**Conclusion for the whole "location" half of the request: it cannot be built.** Not "it is hard" —
the only mechanism that produces a location requires egress this product does not permit. Everything
below is therefore about *network attribution*, not location, and the report must never blur the two.

---

## 3. Magnet OUTRIDER Cross-Reference — the answer is no

Per §0.1 step 3, OUTRIDER carries the most weight. Stated plainly:

> **OUTRIDER does not do this. Not a reduced version of it, not a coarse version of it. It has no
> timeline view, no cross-artifact correlation, and no geolocation of any kind.**

The Magnet OUTRIDER documentation was fetched for this review. Its collection set is
category-and-hit oriented — dark web / P2P / cloud / encryption / anti-forensics / VM / VPN /
cryptocurrency apps and files, browser history and URLs, OS artifacts, RAM capture, drive encryption
status, desktop screenshots, running processes, network devices and IP addresses, keyword and regex
hits, hash matches. Its two Wi-Fi artifacts are **"Wi-Fi Networks Currently Visible"** (a snapshot of
what the radio can see *at scan time*) and **"Wi-Fi Saved Passwords"**. There is no connection-history
artifact and no timeline surface for one to live in.

This is consistent with OUTRIDER's whole model and with what Gateway #2 already recorded: *"OUTRIDER
flags; AXIOM reconstructs."* Cross-artifact timeline correlation is explicitly on the AXIOM side of
that line. OUTRIDER's product promise is intel in under six minutes from portable media; a
correlation view is neither fast-path nor triage-shaped.

**Parity implication:** building this creates **no parity gain**. There is no OUTRIDER row it closes.
It would be a deliberate step past the closest analog into AXIOM's lab territory — which the project
has done before (unallocated carving, the FTS5 search index), but always as an explicit `--lab`
decision with the reasoning on the record. It does not get to arrive as a free side effect of "we
already have both fact sets in memory."

---

## 4. The Precision Problem — measured, not asserted

### 4.1 What the OS actually records: instants, not intervals

This is the finding that decides the module. Across all three OSes, the **persistent** network store
records **one or two isolated join instants per network — never a residency interval.**

| OS | Store | What it retains | Shape |
|---|---|---|---|
| **macOS** | `/Library/Preferences/com.apple.wifi.known-networks.plist` | most recent auto-join, most recent user-join, `AddedAt` | **2 instants**, plus a record-creation event |
| **Windows** | `NetworkList\Profiles` registry | `DateCreated`, `DateLastConnected` | **2 instants** |
| **Linux** | `/etc/NetworkManager/system-connections/*.nmconnection` | `timestamp` (last activation) | **1 instant** |

The macOS case is worse than "coarse", and the existing code already documents why:
`MacWifiKnownNetworks.WifiHistory.EarliestConnectedUtc` is explicitly *"an upper bound on the true
first connection: the store keeps only the most recent system-join and the most recent user-join, so
a network joined many times shows the older of those two, not its actual first ever join."* And
`first_seen_utc` is derived from `AddedAt`, which on the real host **post-dates the last join by up to
3.1 years on 12 of 64 networks** (Cloud Sync). Linux is worse still: `first_seen_utc` is hardcoded
null because NetworkManager records only the last activation.

So `[first_seen_utc, last_connected_utc]` is **not a presence window.** It is the span between two
unrelated events, inside which the machine was joined to that network for an unknown, unrecorded
subset of the time — quite possibly a few minutes at each end and never in between.

**The overlap arithmetic makes this fatal, not merely weak.** The dev host has 64 saved networks, 63
with history, with record-creation dates reaching back to 2022. Treat each as a span and a cookie
created at any point in the last three years falls inside *dozens* of them simultaneously. There is
no ranking signal to break the tie: the store does not say which network was active, only that each
was joined at some instant. A correlator fed this data returns "this cookie was created while the
machine had, at some point, been joined to any of these 40 networks" — which is not evidence, it is
a restatement of the saved-network list.

### 4.2 The continuous log — where it exists, and where it does not

An interval requires a **join/leave pair**. Three candidate sources, evaluated:

**Windows — `Microsoft-Windows-WLAN-AutoConfig/Operational`. ✅ Genuinely available.** Event **8001**
records a successful connect with SSID and BSSID; **8003** records the matching disconnect; **11001**
records association success and whether the profile was created manually or automatically. Pairing
8001/8003 yields a real, bounded residency interval with a named network — exactly the input this
correlation needs. **This codebase already has the parser**: `EvtxParser.cs` is built, and
`windows.eventlogs.lab` deliberately enumerates *every* `*.evtx` present rather than a hardcoded
list, so `Microsoft-Windows-WLAN-AutoConfig%4Operational.evtx` is already being read in Lab Mode. The
missing work is field extraction from the 8001/8003 payloads, not a new collector.
*Known gap to disclose:* if the machine sleeps and wakes in range of the same network, **8003 and
8001 are not written** — so an interval can silently span a sleep, and absence of a disconnect is not
evidence of continuous presence.

**Linux — journald / NetworkManager / wpa_supplicant. ✅ Available.** NetworkManager logs
activation and deactivation with the connection name, and wpa_supplicant logs
`CTRL-EVENT-CONNECTED`/`DISCONNECTED` with the BSSID. `JournaldCollector.cs` and `JournaldParser.cs`
are already built. Same shape as Windows: field extraction, not new acquisition. Retention is the
caveat — journald rotation is site-configured and often short.

**macOS — ❌ NOT AVAILABLE. Measured on the real host, 2026-08-26, macOS 26.2, Apple Silicon.**

This was tested rather than assumed, and both candidate sources fail:

- **`/var/log/wifi.log` exists but is empty of connection data.** The file is present
  (812 KB, `root:admin` 0640) and rotates daily with 10+ days of `.bz2` history — so a collector
  reading it would *look* like it was working. It is not. Every message in it is `airportd`
  command-queue debug noise: 2,447 lines from `airportProcessCommand.m:1728`, 237 from
  `airportdMain.m:1864`, and nothing else of substance. Grepping the live file and a rotated archive
  for `SSID`, `BSSID`, `ASSOC`, `LINK UP/DOWN`, `joined` returns **zero matches**. The 10.11–10.13-era
  association state machine that DFIR writeups still cite is gone from this file. *This is exactly
  the `FsEventsCollector` failure mode CLAUDE.md warns about — a path that resolves, a file that
  reads, and no evidence in it.*
- **The unified log carries the state machine but redacts the network identity.** `/var/db/diagnostics`
  holds 505 MB of `Persist` tracev3, and `airportd` emitted **316,582 lines in 24 hours**, including
  real state transitions: 123 × `AUTO-JOIN: Auto-join COMPLETED`, 1,678 × `LINK DOWN`, plus
  associate/disassociate events. But of **39,750** occurrences of `ssid=`, **39,727 are
  `ssid=<redacted>`**, and *every* `BSSID:` occurrence is `<redacted>`. The `AUTO-JOIN: Known network
  '<redacted>'` lines — 8,735 of them — are redacted too.
  The only cleartext SSIDs that survive are in **scan-offload configuration** messages
  (`'Malik_1st floor ' (wifi.ssid.4d616c...) will be INCLUDED for scan offloads`), which state which
  networks were in the auto-join *list* at that moment — **not which one was joined.**
  Un-redacting requires installing an Apple `com.apple.system.logging` Enable-Private-Data
  configuration profile **on the target**, which is a write to the evidence machine and only affects
  logging from that point forward. Categorically barred, and useless retroactively even if it were not.

**Therefore: on macOS a continuous, SSID-attributed join/leave record does not exist and cannot be
obtained.** Not with root, not in Lab Mode, not with more parser work. This is a hard ceiling, and it
applies to the very platform this feature was proposed on.

### 4.3 Even with a perfect interval, the inference has holes

Worth stating so the confidence banding is honest rather than decorative:

- **A cookie timestamp is a local-clock write by the browser**, not a network event. Clock skew, a
  deliberately altered system clock, and timezone handling all shift it. Gateway #2 already collects
  these as browser-recorded values, not as authenticated times.
- **A cookie can be created without the network the machine is joined to.** Chrome Sync and Firefox
  Sync propagate cookies and history from *other devices*; a `created_utc` may describe a machine that
  was never on the premises. Gateway #2's scope note flags sync data as a distinct artifact class.
- **Wi-Fi is not the only path to the internet.** Ethernet, USB/phone tethering, and a VPN tunnel all
  produce browsing with no Wi-Fi association at all — and a VPN specifically makes the joined network
  irrelevant to where the traffic went.
- **An SSID is not a place.** SSIDs are user-chosen, non-unique, and trivially spoofable. `xfinitywifi`,
  `Starbucks`, and any default router name appear in thousands of locations. Without a BSSID lookup —
  which §2 rules out — the network name supports *"the same network as some other observation"*, and
  nothing stronger.
- **ARP and IP-config facts are snapshots, not history.** `WindowsLiveIocCollector`'s ARP table and the
  OS-metrics IP records describe the machine *at scan time*. They carry no historical timestamp and
  cannot be correlated against a past cookie at all. They are listed in the ask; they do not qualify.

---

## 5. Architectural Options

All evaluated against the non-negotiables: read-only target access, no timestamp mutation, no logs,
ephemeral state, offline-first. **All three pass those trivially** — an analyzer has no target access
by construction. The differences are entirely evidential.

### Option A — Do not build it; ship a disclosure row instead
Add nothing to the analyzer layer. Instead, the report's Saved Wi-Fi Networks table gains one
disclosure line stating what its timestamps are and are not: *"`first_seen_utc` and
`last_connected_utc` are isolated join instants, not a presence window. This device does not record a
continuous connection log, so no browsing activity can be attributed to a specific network."*

- ✅ Zero code, zero risk, zero maintenance. Rung 1 of the ladder.
- ✅ Honest: the tool declines to make a claim its data cannot support, and says why on the record.
- ✅ Correct on macOS *specifically*, where §4.2 shows the interval is unobtainable.
- ❌ Leaves real Windows/Linux capability on the table — those OSes *do* have the interval.
- ❌ Does not answer the question that was asked.

### Option B — Instant-proximity flag over existing facts (the tempting one)
Ship the analyzer now against what is already collected: for each browser timestamp, find saved
networks whose `first_seen_utc`/`last_connected_utc` fall within ±N minutes, emit a `Low`-severity
co-occurrence fact with a confidence band.

- ✅ ~150 LOC, no collector work, works on all three OSes today, sub-millisecond.
- ❌ **Rejected.** §4.1 is the reason: a match here means "a cookie was written near the same minute as
  one recorded join instant." With 64 networks and multi-year spans, near-misses are dense and
  meaningless, and a genuine ±5-minute hit is coincidence at the observed event density.
- ❌ A "confidence band" on this does not fix it — it dresses a coincidence as a graded finding, which
  is worse than not emitting it, because a graded finding looks like it was measured.
- ❌ This is the output the report is most likely to be misread on, and the one hardest to defend under
  cross-examination.

### Option C — Interval sources first, then a super-timeline join *(Recommended)*
Two phases, strictly ordered, with the second gated on the first.

**Phase 1 — extract the intervals (collector-side, amendments to approved gateways, no new module ids):**
- *Windows:* extract SSID/BSSID and interface from WLAN-AutoConfig **8001 / 8003 / 11001** payloads and
  pair them into `network_session` facts with `joined_utc` / `left_utc`. The EVTX channel is already
  parsed by `windows.eventlogs.lab`; this is a field-extraction amendment to **Gateway #20**, not new
  acquisition.
- *Linux:* filter journald for NetworkManager activation/deactivation and wpa_supplicant
  `CTRL-EVENT-CONNECTED`/`DISCONNECTED`, same `network_session` shape. `JournaldParser` is built.
- *macOS:* **explicitly unsupported.** Emit a disclosure fact recording that the platform provides no
  usable continuous log and naming both measured reasons (§4.2). Never a weaker inference in its place.

**Phase 2 — `analyzers.networkcorrelation` (Lab Mode only):** a sort-merge of browser timestamps
against `network_session` intervals. Emits a fact **only** when a timestamp falls strictly inside a
closed `joined_utc`/`left_utc` pair. Output is a network **name**, never a location. Confidence
degrades explicitly and visibly:
`bounded` (inside a closed pair) · `open-ended` (join with no recorded leave — sleep/wake, §4.2) ·
`ambiguous` (overlapping sessions, multiple interfaces) · `none` (no session covers it → emit nothing).

- ✅ The only option where the emitted claim is actually supported by a recorded interval.
- ✅ Phase 1 is cheap because the acquisition already exists on both applicable OSes.
- ✅ Phase 2 stays zero-footprint, in-memory, Lab-gated, and degrades to silence rather than to a guess.
- ✅ Matches the honest end of the industry pattern — plaso/AXIOM Timeline juxtaposition, with the
  merge automated and the *conclusion* still left to the examiner.
- ❌ **Produces nothing on macOS.** On the primary dev platform this feature ships as a disclosure row
  and nothing else, and that must be stated plainly rather than papered over.
- ❌ Costs real collector work before any visible output, on OSes that are not the current build focus.
- ❌ EVTX/journald retention means the interval frequently will not reach back to the artifact of
  interest; a large fraction of real runs will legitimately return `none`.

---

## 6. Recommendation — Option C, staged; Option A if Phase 1 is not wanted

**Recommended Option: C.** It is the only version of this feature whose output is defensible. But the
recommendation carries a condition that is part of it, not a caveat on it:

> **If Phase 1 is not going to be built, the correct answer is Option A — do not build the analyzer
> at all.** Option B is not a smaller version of C; it is a different and worse thing. The analyzer
> has no value independent of the interval facts, and shipping it over instants would emit exactly
> the suggestive-but-indefensible finding this review exists to prevent.

Guardrails, none negotiable:

1. **No location claim, anywhere.** The module emits a network *name*. No coordinates, no map, no
   place name, no "near". No BSSID lookup, no WiGLE, no WPS — offline-first (§2).
2. **Lab Mode only.** This is reconstruction, not triage. It is on AXIOM's side of the line Gateway #2
   drew, and it goes behind `--lab` like the FTS5 index and the carver.
3. **Emit only on a covering interval.** No nearest-neighbour, no ±N-minute fallback, no "closest
   match". A timestamp not covered by a recorded session produces **no fact**.
4. **Severity stays `Low`, or none at all** (open question Q3). This is context, not a threat signal.
   `CriticalIoc`/`CriticalFde`/`CriticalCsam` are reserved and unreachable from here.
5. **Every fact carries its confidence band and its source event ids**, so an examiner can go back to
   the 8001/8003 pair or the journald line that produced it.
6. **The report view is a two-track timeline, not a verdict column.** Network sessions on one track,
   browser artifacts on the other, correlation shown as visual overlap. This is deliberately the
   AXIOM/plaso presentation: it shows the adjacency and leaves the inference to the human.
7. **macOS disclosure is mandatory and specific** — it names `wifi.log` as present-but-empty-of-
   connection-data and the unified log as `<redacted>`, so a future maintainer does not "fix" this by
   pointing a collector at a file that reads fine and yields nothing.

### Open questions for the approver

- **Q1.** Is Phase 1 (Windows WLAN-AutoConfig + Linux journald session extraction) in scope now, given
  the Windows/Linux collectors are not the current build focus and macOS gains nothing?
- **Q2.** Does the Phase-1 Windows work land as an amendment to Gateway #20 (`windows-event-logs.md`)
  or as rows on this review?
- **Q3.** Should correlation facts carry `Severity.Low` or no severity at all (staying
  `SystemContextMetric`)? No severity is the more honest default for pure context.
- **Q4.** Does the two-track timeline view belong in the HTML report only, or also in the GUI (which
  would need the facts grid from Gateway #17 first)?
- **Q5.** Cookie/history facts synced from other devices cannot be excluded reliably. Suppress
  correlation for browsers with sync enabled, or correlate and disclose? Disclose is proposed.

---

## 7. Footprint

**Analyzer half: none.** `IAnalyzerModule` has no target access by construction — `AnalysisContext`
deliberately carries no `TargetPath`. It reads `Facts`, allocates, and returns. Nothing is opened,
spawned, or written.

**Phase-1 collector half:** no *new* footprint. Both sources are files the approved collectors already
read — `Microsoft-Windows-WLAN-AutoConfig%4Operational.evtx` via the existing raw/EVTX path, journald
via the existing reader. The only additions to the footprint log are the parsed record counts, the
session-pair count, and the count of unpaired joins (§4.2 sleep/wake).

**macOS:** if a `wifi.log` read is ever attempted, disclose the path read and that it yielded zero
connection records **by design of the file**, not by failure of the parser.

---

## 8. Ceilings to disclose by name

1. **No location. Ever.** The output is a network name. SSIDs are non-unique and spoofable, and the
   only mechanism that maps one to a place needs network egress this product forbids.
2. **macOS supplies no continuous log.** `wifi.log` retains no connection data on modern macOS;
   the unified log redacts SSID and BSSID. Both measured on a real host, 2026-08-26.
3. **Saved-network timestamps are instants, not windows** — one or two per network on every OS, and on
   macOS `first_seen_utc` can post-date the last join by years (Cloud Sync, 12 of 64 on the dev host).
4. **A missing disconnect is not continuous presence.** Windows omits 8003/8001 across sleep/wake.
5. **Log retention usually loses.** EVTX overwrite-oldest and journald rotation mean the session
   covering an artifact of interest is frequently already gone. `none` is a common, legitimate result.
6. **Browser timestamps are local-clock values**, subject to skew and deliberate alteration.
7. **Synced artifacts may describe another device entirely.**
8. **Ethernet, tethering, and VPN** break the association between a joined network and observed traffic.
9. **ARP and live IP facts are scan-time snapshots** and cannot be correlated against past activity at all.
10. **This is not an OUTRIDER parity feature.** It closes no parity row and goes past the closest
    analog into AXIOM's lab territory, deliberately and on the record.

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
