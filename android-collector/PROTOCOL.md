# ForenSight Collector ⇄ host stream protocol (v1)

The contract between the Kotlin agent (`android-collector/`) and the C# host
(`src/ForenSight.Modules/mobile/android/AgentStreamParser.cs`). Gateway #26 §5. Change both sides in
the same commit and bump `protocol` when a change is not backward compatible.

## Transport

1. The host picks a random 128-bit **nonce** (32 hex chars) and installs the APK with `adb install -g`.
2. The host runs `adb forward tcp:0 localabstract:forensight-<nonce>`; adb prints the local port it chose.
3. The host starts the agent:
   `adb shell am start -W -n app.forensight.collector/.CollectorActivity --es nonce <nonce>`.
4. The agent opens a `LocalServerSocket("forensight-<nonce>")`, accepts **exactly one** connection, streams,
   closes the socket and finishes the activity. It never writes collected data to phone storage and has
   **no INTERNET permission**.
5. The host connects to `127.0.0.1:<port>`, reads until EOF or the `end` record, then — always, in a
   `finally` — removes the forward, force-stops and uninstalls the package.

## Encoding

UTF-8 **NDJSON**: one JSON object per line, `\n`-terminated. Every object has a `t` (type) member. Times
are **milliseconds since the Unix epoch, UTC** (as Android stores them) unless the member name ends in
`_s` (seconds). Unknown members are ignored by the host; unknown `t` values are counted and disclosed,
never dropped silently.

## Records

| `t` | Members | Notes |
|---|---|---|
| `hello` | `nonce`, `protocol` (=1), `agent_version`, `sdk` (int), `package` | **Must be the first line.** The host refuses the stream if `nonce` does not echo its own. |
| `device` | `manufacturer`, `model`, `brand`, `device`, `android_version`, `sdk`, `security_patch`, `build_fingerprint`, `timezone`, `device_name`, `sim_operator`, `phone_numbers` (array) | One record. |
| `sms` | `id`, `thread_id`, `address`, `date`, `date_sent`, `type` (Telephony `MESSAGE_TYPE_*`), `read` (0/1), `seen`, `body`, `sub_id`, `service_center` | One per row of `content://sms`. |
| `mms` | `id`, `thread_id`, `date_s`, `date_sent_s`, `msg_box`, `read`, `subject`, `addresses` (array of `{address, type}`; type 137=FROM, 151=TO, 130=CC), `parts` (array of `{seq, ct, name, text, size, sha256}`) | One record per MMS with every part merged (Gateway #26 §7: one MMS = one row). `sha256` is computed on the phone while streaming the part; the bytes themselves are not sent in v1. |
| `call` | `id`, `number`, `name`, `date`, `duration_s`, `type` (`CallLog.Calls.*_TYPE`), `sub_id`, `phone_account` (component, e.g. `com.whatsapp/…`), `features`, `geocoded_location`, `is_read` | |
| `contact` | `id`, `name`, `numbers` (array), `emails` (array), `organisation`, `account_types` (array), `times_contacted`, `last_contacted`, `starred` | One per aggregate contact. |
| `calendar` | `id`, `title`, `dtstart`, `dtend`, `all_day`, `location`, `description`, `organizer`, `attendees` (array), `account_name`, `account_type`, `deleted` | |
| `app` | `package`, `label`, `version_name`, `version_code`, `first_install`, `last_update`, `installer`, `system` (bool), `updated_system` (bool), `launcher` (bool), `enabled` (bool), `granted_permissions` (array), `requested_permissions` (array) | Every package; the host applies the noise rule. |
| `usage` | `package`, `begin`, `end` | Foreground slices from `UsageStatsManager.queryEvents` (RESUMED→PAUSED), already paired by the agent. |
| `media` | `id`, `path`, `name`, `size`, `mime`, `taken`, `modified_s`, `width`, `height`, `lat`, `lon`, `bucket` | MediaStore listing only (Phase 1). |
| `bluetooth` | `name`, `address`, `type`, `bond_state` | Bonded devices. |
| `account` | `name`, `type` | `AccountManager.getAccounts()`. |
| `error` | `artifact`, `message` | A reader failed (e.g. `SecurityException`). The host runs the ADB fallback for that artifact where one exists. |
| `done` | `artifact`, `count` | A reader finished. An artifact with no `done` is treated as failed. |
| `end` | `counts` (object) | Last line. |

Artifact names used by `error` / `done`: `device`, `sms`, `mms`, `calls`, `contacts`, `calendar`,
`apps`, `usage`, `media`, `bluetooth`, `accounts`.
