# 17. The trust-anchor ceremony (L4)

**Status: decided, not yet executed.** The three open questions were answered by the operator on
2026-09-23 and are recorded in §17.8. When this is run, it is run **once**, and most of it cannot be
undone.

> **⚠ There is engineering work that must land BEFORE the ceremony — see §17.0.** Two of the three
> decisions are code changes, not station procedure, and doing them afterwards means re-issuing every
> licence.

**Who this is for:** you, on the offline signing station, on the day ForenSight stops being a dev
build and becomes a product. Everything here happens at HQ on an air-gapped machine.

**What it is:** replacing the development trust anchors — whose private half is committed in this
repository — with production anchors only you hold. Until this is done:

- `dotnet publish -c Release` refuses with `FSG8001`, so there is no release build, no tag, no
  GitHub Release.
- Every licence you could issue is signed with a key anyone who clones the repo already has.

Day-to-day issuance is `docs/manual/16-signing-station.md`. This document is the one-time ceremony
that must happen before any of it is real.

---

## 17.0 Prerequisite code changes — do these first

**Status: ✅ LANDED (`4df6e33`, 2026-09-24).** Both changes are committed on `main`, the suite is
green at 3496 tests, and a `publish -c Release` fails closed with `FSG8001`. Verified in both
directions: the guard also *passes* when correct release pins are filled in, so step 5 will work.
Read the rest of this section for what was built; nothing here is left to do.

**One manual step per checkout.** `keygen-dev` now writes a second private bundle,
`dev-release-provisioning.json`, which is gitignored and so does not travel with a clone or a merge.
`tests/ForenSight.Tests/Resources/dev-release-provisioning.json` must be copied in by hand or the
suite will not build. It is present on this machine.

**The licence keypair was deliberately NOT regenerated.** Doing so would have killed every dev licence
in the field — the `/Volumes/exFAT` test stick, both VMs, `dev-license/` — for no gain, since step 2
of this ceremony regenerates everything anyway. Only the release half was installed, plus a re-signed
`forensight-acquirers.manifest.sig` (the manifest JSON itself is byte-identical).

Two decisions are implemented in the repository, not on the station. Both must be committed, built
and green **before** step 1, because the ceremony generates key material whose shape they determine.

**(a) Split the licence key from the release key (D1 — decided: SPLIT).**

| Key | Signs | Used |
|---|---|---|
| **Licence key** | licence files, entitlement sealing | every time a customer buys or renews |
| **Release key** | update-bundle manifests, the acquirer manifest | a handful of times a year |

The split is about **exposure through use**, and about the two keys failing differently. A leaked
licence key costs revenue — people run unpaid copies. A leaked **release key** lets an attacker ship
a malicious ForenSight update to law-enforcement agencies, which is a supply-chain attack on your
customers, not a commercial problem. Those two must never share a fate, and the dangerous one should
be the one that almost never comes out of the safe.

The acquirer manifest moves to the **release** key: it is a vendor-artifact integrity claim of the
same shape as a bundle, and it gates loading a kernel driver onto a target machine.

Work required: `keygen` emits two keypairs; a second public artifact (`release-pubkey.bin`) is
embedded; `LicenseService.VerifyReleaseSignature` reads the release anchor instead of the licence
anchor; `AcquirerManifest` verification follows it.

**(b) Convert the release guard to an allowlist (decided: YES).**

`Directory.Build.targets` today is a denylist of four known-bad dev hashes, and its own comment names
the hole: a locally regenerated dev key sails straight through. Convert it to require an exact match
against the production anchor hashes, keeping the dev denylist entries as well — they cost nothing.
Update `ReleaseAnchorGuardPinTests`, which is the only thing standing between you and a guard that
silently approves anything.

This cannot be done before the ceremony *fully* — the production hashes do not exist until step 2 —
so land the allowlist **mechanism** first with the pins empty and failing closed, then fill the pins
in step 5.

---

## 17.1 Read this before you start

**Three things here are irreversible.** Not "difficult to undo" — irreversible.

| | What | Consequence |
|---|---|---|
| 1 | **The keypair** | Lose the private seed and you can never issue or renew a licence for any existing customer, ever. There is no recovery path, no escrow, no reset. Leak it and anyone can mint licences that your binaries accept. |
| 2 | **The salt** | Changing it re-keys *every* fingerprint. Swap it once, before the first licence. Swap it later and every licence in the field stops matching, with no way to fix them but re-issuing all of them. |
| 3 | **Anchor regeneration invalidates every licence already signed** | Including every dev licence on your own machines and the one on the test stick. They do not degrade; they stop verifying. |

**Do not begin until you have:** an air-gapped machine you are willing to keep, two encrypted offline
backup targets, and an hour where nobody needs a build.

---

## 17.2 Preconditions

1. **The station is air-gapped and stays that way.** No wifi, no ethernet, no pairing. It exists to
   hold one file.
2. **§17.0 is committed, built and green.**
3. **The working tree is clean and the suite is green.** You are about to change what "valid" means;
   start from a known state.
4. **You accept that the dev licences die.** Your own machines and the test stick will need re-issuing
   from the production key afterwards — see §17.6.

---

## 17.3 The ceremony

### Step 1 — swap the salt

`src/ForenSight.Modules/licensing/DeviceFingerprint.cs` carries:

```csharp
private const string DevSalt = "ForenSight-DEV-fingerprint-salt-v1-REPLACE-AT-PACKAGING";
```

Replace it with a generated value:

```bash
openssl rand -base64 32
```

**Be honest about what this buys.** The salt is compiled into the binary, so it is not a secret in
any strong sense, and the code comment says so already. What it stops is every ForenSight build in
the world computing identical fingerprints from identical hardware, and it removes a literal string
that says `REPLACE-AT-PACKAGING` from a shipped forensic tool. That is worth doing. It is not a
security control, and must not be described as one.

Record the value in the station's sealed notes. If you ever rebuild from a clean checkout and forget
it, every licence you have issued stops matching.

### Step 2 — generate the production anchor set

```bash
triage license keygen-dev --out-dir ./production-anchors --acquirers-dir ./sidecar/acquirers
```

The subcommand is still named `keygen-dev` — it is the same mathematics, and renaming it is cosmetic
work for a command run once. What makes these anchors production is **where the private half lives**,
not what the command is called. *(If that naming bothers you, rename it before the ceremony, not
after — a rename afterwards touches a file whose hash is pinned.)*

After §17.0(a) this produces **two** keypairs, not one:

| File | Contains | Safe to commit? |
|---|---|---|
| `production-provisioning.json` | **Both Ed25519 private seeds and the content key** | ☠️ **NEVER.** This is the crown jewel. |
| `license-pubkey.bin` | Licence public key | ✅ yes — embedded |
| `release-pubkey.bin` | Release public key | ✅ yes — embedded |
| `entitlements.bin` | Sealed tier→module table | ✅ yes |
| `forensight-acquirers.manifest` + `.sig` | Pinned acquirer hashes, signed with the RELEASE key | ✅ yes |

**Consider generating the two keypairs in separate runs and storing the release seed apart from the
licence seed.** The whole point of the split (§17.0a) is that they fail differently; keeping both in
one file recreates the single point of failure you just paid to remove. One file is acceptable if
both live in the same safe anyway — decide deliberately rather than by default.

**Rename `dev-provisioning.json` to something that cannot be confused with the committed test
fixture** — `production-provisioning.json`. There is a file of the same name under
`tests/ForenSight.Tests/Resources/` whose private half is public. Two files, same name, opposite
consequences, is an accident waiting to happen.

### Step 3 — back up the private seed, before you do anything else

**Decided scheme: one encrypted USB + one paper copy, two buildings** (§17.8 Q3, option B).

The seed is 32 bytes. You are not protecting gigabytes — you are protecting something that fits on an
index card, which is why paper is a serious option rather than a joke.

| Copy | Medium | Where |
|---|---|---|
| 1 | Encrypted USB — `age` or `gpg`, long passphrase | Home safe |
| 2 | **Paper**: base64 seed + a QR of the same bytes + its SHA-256 + the fingerprint salt | Sealed tamper-evident envelope, second building (bank locker or a relative's safe) |

**Why not two USB sticks.** Two sticks bought together, written the same day, stored the same way,
fail the same way — unpowered flash loses charge over years. Paper and flash share no failure mode:
no controller, no charge decay, no filesystem. The QR removes transcription error; the SHA-256 tells
you whether a transcription worked before you rely on it.

**The passphrase is memorised and also written somewhere that is NOT with either copy.** A passphrase
stored beside the ciphertext is decoration.

**Include the salt on the paper copy** even though it is committed in the repository. If you ever
lose the repo and the key together, the salt is what makes previously issued fingerprints
reproducible.

**Restore-test both before continuing**, and put an annual re-verification in your calendar. Media
rot is silent; you would otherwise discover it on the day a customer needs a renewal.

### Step 4 — install the public anchors

Copy the public artifacts into `src/ForenSight.Modules/Resources/`, replacing the dev ones:

```
license-pubkey.bin
release-pubkey.bin                  <- new, from the D1 split
entitlements.bin
forensight-acquirers.manifest
forensight-acquirers.manifest.sig
```

### Step 5 — fill in the allowlist pins

The allowlist **mechanism** landed in §17.0(b); this is where its pins get their values, because the
production hashes did not exist until step 2.

Compute the SHA-256 of each artifact installed in step 4 and pin it in `Directory.Build.targets`, so
`publish -c Release` fails unless the embedded anchor matches *exactly*. Keep the four dev denylist
entries as well — they cost nothing and they keep saying no to the one key whose private half is
public.

Then make `ReleaseAnchorGuardPinTests` green. It exists to catch pin drift, and it is the only thing
standing between you and a guard that silently approves anything.

**Why this replaced a denylist.** The old guard asked "is this one of the four bad anchors I know
about?" — which a freshly generated dev key answers "no" to, and sails through. The allowlist asks
"is this *the* anchor?", which is the question that actually matters. Before today there was no fixed
correct hash to allow; from today there is.

### Step 6 — rebuild and confront the test suite

```bash
dotnet build ForenSight.sln -c Release
dotnet test tests/ForenSight.Tests -c Debug
```

**Expect failures here, and do not paper over them.** `LicenseGate.Create` takes an optional
`anchor` parameter and only falls back to `LicenseAnchor.Embedded()` when none is passed. So:

- Tests that **inject** a dev anchor keep working, untouched. That is the right pattern.
- Tests that go through the **embedded** anchor will now verify against the production key, and any
  fixture licence signed with the dev key fails.

Fix those by injecting the dev anchor explicitly, never by weakening the gate and never by putting
the production seed anywhere a test can read it. A test that needs a real licence should mint one
against the *dev* keypair and inject the matching dev anchor — production material never enters the
test tree.

### Step 7 — prove it end to end

```bash
# Release publish now succeeds where it previously failed FSG8001
dotnet publish src/ForenSight.Cli/ForenSight.Cli.csproj -c Release -r osx-arm64 \
    --self-contained /p:PublishSingleFile=true -o ./verify

# A licence signed with the PRODUCTION key is accepted
./verify/forensight license request --out req.json
triage license issue --request req.json --out lic.forensight \
    --provisioning ./production-provisioning.json --licensee "HQ self-test" --tier FULL --days 30
./verify/forensight license status --license lic.forensight     # must say Valid (RUNNABLE)

# A licence signed with the DEV key is now REFUSED
./verify/forensight license status --license ./dev-license/license.forensight   # must NOT be Valid
```

**That last check is the one that proves the ceremony worked.** If a dev-signed licence still
validates, the binary is carrying the old anchor and nothing has actually changed.

---

## 17.4 What to commit, and what must never leave the station

**Commit:** the three public artifacts under `Resources/`, the salt change, the guard/pin changes,
and any test fixes from step 6.

**Never commit, never copy off the station, never back up to anything networked:**
`production-provisioning.json`. `.gitignore` already covers `dev-provisioning.json` and
`**/dev-provisioning.json` — **add the production filename to `.gitignore` before step 2**, so the
file is ignored from the moment it exists rather than after you notice.

---

## 17.5 After the ceremony

- Every licence is issued with `triage license issue` per `docs/manual/16-signing-station.md`.
- You are a customer of your own scheme now: your dev machines and the test stick get licences the
  same way anyone else does. There is no developer bypass, and adding one would defeat the exercise.
- Acquirer changes use `resign-acquirers`, **never** `keygen-dev` — the latter mints a new keypair
  and invalidates every licence in the field. The CLI help says this; believe it.

## 17.6 Re-licensing your own estate

Immediately after, re-issue for: each dev machine, the exFAT test stick, and any VM that runs
licensed scans. Each needs its own `license request` run **from the medium it will live on**, then an
issue against the production key. Expect this to take longer than you think; the test stick alone
needs the binary run from the stick, not from the build tree.

## 17.7 If the worst happens

| Event | What you can do |
|---|---|
| **Seed lost, backups gone** | Nothing for existing customers. Generate a new keypair, ship new binaries, re-issue every licence. Every deployed copy is dead until updated. |
| **Seed leaked** | Same rebuild, plus every licence ever issued must be treated as forgeable. There is no revocation (§2.4) — expiry is the only handle, which is why annual terms matter. |
| **Salt lost after issuing** | Fingerprints cannot be recomputed. Every licence must be re-issued from fresh customer requests. |
| **Guard pins drift** | `ReleaseAnchorGuardPinTests` catches it — if it is green and the allowlist is in place, a forgeable anchor cannot publish. |

---

## 17.8 Decisions taken (operator, 2026-09-23)

| # | Question | Decision |
|---|---|---|
| D1 | Split the bundle-signing key from the licence key? | **YES — split.** Implemented in §17.0(a). Rationale: exposure through use, and the two keys fail differently. A leaked licence key costs revenue; a leaked release key ships malware to law-enforcement agencies. |
| Q2 | Convert the release guard from a denylist to an allowlist? | **YES.** Mechanism in §17.0(b), pins filled in step 5. |
| Q3 | Where do the backups live? | **Option B — one encrypted USB + one paper copy, two buildings.** Detail in step 3. Chosen over two USB sticks because identical flash media share a failure mode; paper and flash do not. |

Two related decisions recorded elsewhere, for completeness:

- **P4 (code signing) stays deferred** until the demo is accepted. Apple Developer Program and a
  Windows EV certificate are bought then, not now.
- **L0 (verifying `SerialReaderLinux` on real x86-64 hardware) is deferred** and will be done by the
  operator after publishing. **Consequence, stated once: do not issue a Linux licence to a customer
  until that verification happens.** The reader has never run against a real `/sys`, and the identical
  bug shipped on both macOS and Windows. Windows and macOS licences are unaffected.
