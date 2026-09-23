# 17. The trust-anchor ceremony (L4) — DRAFT, not yet executed

**Status: draft for review. Nothing here has been run.** When it is run, it is run **once**, and most
of it cannot be undone.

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
2. **You have decided D1** — whether bundle signing gets its own key, separate from the licence key
   (`docs/PLAN-SHIP-UPDATES-LICENSING-PUBLISHING.md`, decisions table). Decide **before** the
   ceremony: splitting afterwards means re-issuing every licence, which is the thing this document
   exists to make you do only once. Cost of splitting now: one extra embedded public key.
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

It produces four files:

| File | Contains | Safe to commit? |
|---|---|---|
| `dev-provisioning.json` | **The Ed25519 private seed and the content key** | ☠️ **NEVER.** This is the crown jewel. |
| `license-pubkey.bin` | The public key | ✅ yes — embedded in the binary |
| `entitlements.bin` | Sealed tier→module table | ✅ yes |
| `forensight-acquirers.manifest` + `.sig` | Pinned acquirer hashes, signed | ✅ yes |

**Rename `dev-provisioning.json` to something that cannot be confused with the committed test
fixture** — `production-provisioning.json`. There is a file of the same name under
`tests/ForenSight.Tests/Resources/` whose private half is public. Two files, same name, opposite
consequences, is an accident waiting to happen.

### Step 3 — back up the private seed, before you do anything else

Two encrypted copies, two physical locations, neither networked. Verify each restores *before*
continuing. A backup you have not restored from is a belief, not a backup.

### Step 4 — install the public anchors

Copy the three public artefacts into `src/ForenSight.Modules/Resources/`, replacing the dev ones:

```
license-pubkey.bin
entitlements.bin
forensight-acquirers.manifest
forensight-acquirers.manifest.sig
```

### Step 5 — deal with the release guard

This is the step most likely to go wrong, and the one worth changing while you are here.

`Directory.Build.targets` holds a **denylist**: four `DevSha256` pins, and the guard errors if a file
on disk still hashes to one of them. After step 4 the hashes differ, so the guard falls silent and
`publish -c Release` works.

**But the guard's own comment already names its blind spot:**

> it cannot catch a LOCALLY regenerated dev key swapped into Resources. Turn the pins into a required
> `$(ForenSightReleaseAnchorSha256)` allowlist if that ever becomes a real workflow.

**This ceremony is exactly when that becomes worth doing.** Before today there was no fixed correct
hash to allow. From today there is. A denylist asks "is this one of the four bad anchors I know
about?" — an allowlist asks "is this *the* anchor?", which is the question that actually matters, and
it closes the hole permanently.

**Recommendation: convert the guard to an allowlist as part of this ceremony.** Pin the SHA-256 of
each production artefact and have `publish -c Release` fail unless the embedded anchor matches
exactly. Keep the dev denylist entries too — belt and braces, and they cost nothing.

Then update `ReleaseAnchorGuardPinTests`, which exists to catch pin drift. It must be green before
you publish; it is the only thing standing between you and a guard that silently approves anything.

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

**Commit:** the three public artefacts under `Resources/`, the salt change, the guard/pin changes,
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

## 17.8 Open questions for the operator

1. **D1 — split the bundle-signing key from the licence key?** Decide before step 2. Cheap now; it
   means re-issuing everything later.
2. **Convert the guard to an allowlist?** §17.5 recommends yes, as part of this ceremony.
3. **Rename `keygen-dev`?** Cosmetic, and if done, do it before the ceremony.
4. **Where do the two encrypted backups physically live?** Write the answer down before step 3, not
   during it.
