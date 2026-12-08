# 19. The signing station — runbook

**Audience: the vendor, not the customer.** This is the operating procedure for the offline machine
that holds ForenSight's Ed25519 private seed and mints customer licences. Everything a *customer*
needs is in [16 — Licensing](16-licensing.md).

Read §19.1 before you set the station up, and §19.2 before you issue anything.

---

## 19.1 What the station is, and the two ways it ends the product

The signing station is one machine that holds `dev-provisioning.json` — the file containing the
**Ed25519 private seed** that signs every licence, and the **entitlement content key** that unlocks
the sealed tier→module table. The public halves are embedded in every shipped binary. That asymmetry
is the entire licensing scheme: the field verifies, only the station signs.

Two failure modes, stated first because neither is recoverable:

**If the seed is LOST**, no existing customer can ever be issued or renewed again. Not "we generate a
new key and carry on" — a new key produces licences that the binaries already in the field refuse,
because they verify against the *old* embedded public key. Restoring service would mean rebuilding,
re-signing and redistributing the binary to every customer, and re-issuing every licence, with every
customer offline and mid-case while you do it.

**If the seed LEAKS**, anyone who has it can mint a valid licence at any tier, for any device, with
any expiry, and no shipped binary can tell it from yours. There is no revocation and no online check
([16 §16.8](16-licensing.md), ship plan §2.4), so there is no way to withdraw the forgeries. The only
remedy is the same forced re-key above.

So the station's whole job is to make those two events impossible, and its rules follow from that.

### The rules

1. **The station is air-gapped, and stays that way.** No Ethernet, no Wi-Fi, no Bluetooth, no phone
   tethering, no "just this once to install an update". A laptop in a drawer is fine and is the
   intended shape. If it has ever been online since the seed landed on it, treat the seed as
   potentially exposed and re-key before the first real customer, not after.
2. **The private seed never touches a networked machine.** Not to "generate it somewhere convenient",
   not to copy it through a cloud drive, not in a chat message or an email to yourself. It is
   generated on the station and it stays on the station.
3. **Requests and licences cross the gap on removable media, one direction at a time.** A request
   file in, a licence file out. Nothing else crosses; in particular, never carry `dev-provisioning.json`
   out on that stick.
4. **Back the seed up encrypted, offline, in two physically separate places.** Two encrypted USB
   sticks or two encrypted optical discs, in two buildings, is enough and is the point: one fire
   must not be able to end the product. Test that you can actually restore from a backup *before*
   you rely on it — an untested backup is a belief, not a backup.
5. **The backup passphrase is not stored with the backup**, and is itself known to more than one
   person or held in a sealed physical escrow. Losing the passphrase loses the seed.
6. **The fingerprint salt is swapped exactly once, forever.** See §19.5 — this is the trap most
   likely to be walked into by someone doing the right-looking thing.

---

## 19.2 The round trip — request in, licence out, row in the ledger

### Step 1 — the customer sends a request

They run this **from the USB stick or external drive ForenSight will live on**:

```bash
ForenSight license request --out forensight-request.txt
```

The command prints where it resolved to, names the medium, and refuses outright if the controller
serial is unreadable. The file it writes contains a salted SHA-256 fingerprint, a human-readable
medium description, the host OS, the tool version and a timestamp — no raw serial, nothing secret.
They send it to you (a request-form upload or email).

### Step 2 — you check it, commercially and then technically

Commercially: have they paid, which tier, is this a new seat or a renewal.

Technically, there is exactly one thing to look at, and it is the `medium` line: **does the device
description match what the customer told you they were using?** A request that says
`APPLE SSD AP0256Q, 245.11 GB, internal or direct-attached` from a customer who told you they were
setting up a field stick means they ran the command from their laptop. Bounce it back before you
issue — re-issuing later costs you a support cycle and them a working tool.

The medium string is **unverified and customer-supplied**. It is a sanity check for a mistake, not a
defence against a lie; the binding is the fingerprint and nothing else.

### Step 3 — you issue, on the station

```bash
triage license issue \
  --request ./forensight-request.txt \
  --out ./license.forensight \
  --provisioning /path/to/dev-provisioning.json \
  --licensee "Delhi Police Cyber Cell" \
  --tier LAB --days 365 \
  --ledger /path/to/issuance-ledger.csv
```

The command validates the request as untrusted input (schema, 64-lowercase-hex fingerprint, field
lengths, no control characters), prints exactly what is about to be signed, and waits for you to type
`yes`. **Read that summary.** Tier, expiry and the LE flag come from your flags and never from the
file — a request cannot choose its own entitlements — but a typo in your own flags is signed just as
faithfully as a correct one, and there is no revocation.

`--yes` skips the prompt. Use it only in a scripted station, never interactively "to save a keypress".

### Step 4 — the ledger row is written for you

`license issue` appends one row to the CSV named by `--ledger` (default: `issuance-ledger.csv` beside
the output file). Point it at **one ledger for the whole station** — a per-folder ledger is a ledger
you will not find in eighteen months.

### Step 5 — email the licence back

They drop `license.forensight` beside the binary **on the same medium** and confirm:

```bash
ForenSight license status --license ./license.forensight
```

`Valid (RUNNABLE)` and a bound fingerprint matching their host fingerprint means done. It never needs
a network again.

---

## 19.3 The issuance ledger

```
issued_utc,licensee,tier,bound_fingerprint,medium,expiry_utc,tool_version
```

**Append-only.** Rows are added and never edited or deleted, including wrong ones. A mis-issued
licence is corrected by issuing a replacement and adding a *second* row, never by rewriting the first
— the fact that the wrong licence exists and works until its expiry is exactly what the ledger is for.

This CSV is:

- your answer to *"we never received our licence"* — the row proves what was issued, to whom, when,
  bound to which device;
- your only inventory of what is in the field, since there is no revocation and no online check;
- what you search when a customer changes medium and you need their history.

Back it up alongside the seed. It is not secret (it contains no key material and no raw serial), but
it is irreplaceable.

It is opened in a spreadsheet, and `licensee` and `medium` originate in a file that arrived by email,
so `license issue` prefixes any value starting `=`, `+`, `-` or `@` with an apostrophe before writing
it. Leave that apostrophe alone.

---

## 19.4 When a customer changes medium

One licence, one medium. A new stick or a new SSD has a different controller serial, therefore a
different fingerprint, therefore needs its own licence. There is no transfer mechanism and there
cannot be one offline — the old licence keeps working on the old medium until it expires, because
nothing can reach out and stop it.

The procedure is the ordinary round trip: they run `license request` **from the new device**, you
issue against it, you add a ledger row. Note in your own records that the old fingerprint is
superseded; the ledger will show both.

Whether a device swap is free or chargeable is a commercial decision — make it before the first one
arrives, because you will be asked mid-case.

**A ForenSight *update* never invalidates a licence**, and this is worth saying to customers
unprompted. The fingerprint is computed from the physical disk, and neither the binary's bytes nor
its directory nor the sidecar are inputs to it. Updating in place on the same stick changes nothing.
Writing a *fresh* stick at HQ is a new medium and needs its own licence.

---

## 19.5 The salt — swapped once, forever

The device fingerprint is `SHA-256(controller serial ‖ salt)`. The salt is a **packaging constant**,
not a configuration value. It is generated with the real trust anchors at productionisation
(ship plan L4, [17 — Release packaging](17-release-packaging.md) §5) and **never changed again**.

If a later release ships a different salt, every licence already in the field stops matching — not
because any medium changed, but because the *function* changed. Every customer is refused at once,
mid-case, with no way to fix it except re-issuing every licence ever issued.

Treat it like a database primary key. When you swap it, swap it once, before the first real customer,
and record in the ledger which salt generation every row was issued under.

---

## 19.6 What this scheme does not do

Stated here so nobody on the vendor side over-promises it in a quote or on a stand:

- It does **not** stop the files being copied. Nothing does. It stops the copy *running*, on any
  medium other than the one the licence names.
- A **licensed** attacker can memory-dump their own valid install.
- Clock rollback is **detected, not prevented**.
- A serial **spoofed with a known-legitimate value** remains possible.

Never described as tamper-proof. See [16 §16.8](16-licensing.md) and Planning.md §15.
