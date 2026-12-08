# ForenSight Collector ⇄ host stream protocol (v2)

The contract between the Kotlin agent (`android-collector/`) and the C# host
(`src/ForenSight.Modules/mobile/android/AgentStreamParser.cs`). Gateway #26 §5. Change both sides in
the same commit and bump `protocol` when a change is not backward compatible.

## Transport

1. The host picks a random 128-bit **nonce** (32 hex chars) and a random 256-bit **secret** (64 hex chars),
   and installs the APK with `adb install -g` (never `-r`: a package already present is refused, not replaced).
2. The host runs `adb forward tcp:0 localabstract:forensight-<nonce>`; adb prints the local port it chose.
3. The host starts the agent:
   `adb shell am start -W -n app.forensight.collector/.CollectorActivity --es nonce <nonce> --es auth <sha256(secret)>`.
   Only the secret's SHA-256 (lower-case hex of the ASCII secret) appears in `am start`, whose arguments other
   processes and logs may see; the secret itself travels only inside the forwarded connection.
4. The agent opens a `LocalServerSocket("forensight-<nonce>")` and accepts connections until one **authenticates**:
   its peer uid is 2000 (shell — adbd's forward) AND its first line (≤ 128 bytes, `\n`-terminated) hashes to
   `auth`. Any other connection is closed without a word; a connection that sends no secret line within 5 s is
   closed too (read timeout), and after 5 failed attempts the agent gives up. It streams
   to the authenticated connection only, closes the socket and finishes the activity. It never writes collected
   data to phone storage and has **no INTERNET permission**.
5. The host connects to `127.0.0.1:<port>`, sends `<secret>\n`, then reads until EOF or the `end` record. It saves
   the bytes exactly as received (and their SHA-256), caps each line at 16 MiB (a longer line is counted as
   malformed, not parsed), and — always, in a `finally` — removes the forward, force-stops and uninstalls the
   package it installed.

## Encoding

UTF-8 **NDJSON**: one JSON object per line, `\n`-terminated. Every object has a `t` (type) member. Times
are **milliseconds since the Unix epoch, UTC** (as Android stores them) unless the member name ends in
`_s` (seconds). Unknown members are ignored by the host; unknown `t` values are counted and disclosed,
never dropped silently.

## Records

| `t` | Members | Notes |
|---|---|---|
| `hello` | `nonce`, `protocol` (=2), `agent_version`, `sdk` (int), `package` | **Must be the first line.** The host refuses the stream if `nonce` does not echo its own. |
| `device` | `manufacturer`, `model`, `brand`, `device`, `android_version`, `sdk`, `security_patch`, `build_fingerprint`, `timezone`, `device_name`, `sim_operator`, `phone_numbers` (array) | One record. |
| `sms` | `id`, `thread_id`, `address`, `date`, `date_sent`, `type` (Telephony `MESSAGE_TYPE_*`), `read` (0/1), `seen`, `body`, `sub_id`, `service_center` | One per row of `content://sms`. |
| `mms` | `id`, `thread_id`, `date_s`, `date_sent_s`, `msg_box`, `read`, `subject`, `addresses` (array of `{address, type}`; type 137=FROM, 151=TO, 130=CC), `parts` (array of `{seq, ct, name, text, size, sha256}`) | One record per MMS with every part merged (Gateway #26 §7: one MMS = one row). `sha256` is computed on the phone while streaming the part; the bytes themselves are not sent in v1. |
| `call` | `id`, `number`, `name`, `date`, `duration_s`, `type` (`CallLog.Calls.*_TYPE`), `sub_id`, `phone_account` (component, e.g. `com.whatsapp/…`), `features`, `geocoded_location`, `is_read` | |
| `contact` | `id`, `name`, `numbers` (array), `emails` (array), `organisation`, `account_types` (array), `times_contacted`, `last_contacted`, `starred` | One per aggregate contact. |
| `calendar` | `id`, `title`, `dtstart`, `dtend`, `all_day`, `location`, `description`, `organizer`, `attendees` (array), `account_name`, `account_type`, `deleted` | |
| `app` | `package`, `label`, `version_name`, `version_code`, `first_install`, `last_update`, `installer`, `system` (bool), `updated_system` (bool), `launcher` (bool), `enabled` (bool), `granted_permissions` (array), `requested_permissions` (array) | Every package; the host applies the noise rule. |
| `usage` | `package`, `begin`, `end`, `end_reason` | Foreground slices from `UsageStatsManager.queryEvents`, already paired by the agent. A slice ends at the app's PAUSED or STOPPED event, or for every open app at SCREEN_NON_INTERACTIVE or DEVICE_SHUTDOWN. `end_reason` is `paused`, `stopped`, `screen_off`, `shutdown`, or `open` (no `end`: still open at collection). |
| `media` | `id`, `path`, `name`, `size`, `mime`, `taken`, `modified_s`, `width`, `height`, `lat`, `lon`, `bucket` | MediaStore listing only (Phase 1). |
| `bluetooth` | `name`, `address`, `type`, `bond_state` | Bonded devices. |
| `account` | `name`, `type` | `AccountManager.getAccounts()`. |
| `error` | `artifact`, `message` | A reader failed (e.g. `SecurityException`, or the provider returned no cursor). The host runs the ADB fallback for that artifact where one exists. |
| `done` | `artifact`, `count` | A reader finished. An artifact with no `done` is treated as failed. |
| `end` | `counts` (object) | Last line. |

Artifact names used by `error` / `done`: `device`, `sms`, `mms`, `calls`, `contacts`, `calendar`,
`apps`, `usage`, `media`, `bluetooth`, `accounts`.

## Wi-Fi key helper (separate from the socket stream)

`WifiKeys.kt` is a second entry point in the same APK. The host runs it only while the app is installed and only for the OS Artifacts
category: `adb shell CLASSPATH=<path from pm path> app_process /system/bin app.forensight.collector.WifiKeys`. It therefore runs as the
adb shell user (uid 2000), which Android 11+ allows to call `IWifiManager.getPrivilegedConfiguredNetworks` (the overload is chosen
by parameter types: `(pkg, featureId)` on 11 to 12, `(pkg, featureId, Bundle)` on 12L+ with the attribution source in the Bundle). It
prints NDJSON to **stdout** (not the socket), writes nothing to the phone, and exits. The host saves the stdout as `phone/wifi-keys.ndjson`.

| `t` | Members |
|---|---|
| `wifi` | `ssid` (quoted text or bare hex, as Android stores it), `id` (network id), `psk` (quoted passphrase, or 64-digit hex), `wep` (array of up to four keys), `wep_tx_index`, `hidden`, `km` (array of `WifiConfiguration.KeyMgmt` bit numbers), `identity` and `eap` (enterprise only; never its password), `not_user` (true for Passpoint, suggestion, temporary or carrier networks) |
| `wifi_status` | `state` (`ok`, `unsupported`, `refused`, `error`), `sdk`, `message`, `count` |

## Version history

- **v2 (additive, no bump)** — `media` records gain `trashed` (`MediaStore` `is_trashed`), `expires_s` (`date_expires`, seconds: the trash time plus the 30-day
  window) and `favorite` (`is_favorite`); on Android 11+ the query now includes trashed items (`android:query-arg-match-trashed` = 1).

- **v2** — the host authenticates to the agent with a secret (`auth` extra = its SHA-256); a null provider
  cursor is an `error`, never an empty `done`.
- **v1** — first version.
