# HQ correlation rule packs

Drop `*.json` files here and the correlation stage loads them as extra playbooks, with no new build.
This folder ships empty on purpose: the build carries no live pack.

A pack only combines acts the engine already projects. It holds no code, no severity and no new
projections. A pack finding is never above High and is never Critical (gateway section 3.6).

## Rules of the road

- Every id starts `HQ-` (letters, digits, `-`, `_`, `.`; at most 64 characters) and is unique across all files.
- Caps: 64 files, 256 KB per file, 50 playbooks per file, 8 steps per playbook (and at least 2).
- A file with anything unknown (property, field, operator, act kind, regex construct) or any cap breach is
  rejected whole and a line saying why goes to the footprint log. Nothing from it is half-loaded.
- Each loaded file is disclosed in the footprint log with its SHA-256 and playbook count. Each finding it
  produces carries `rule_source = "hq-pack:<file>@<first 8 hex of the file's SHA-256>"`, and the Correlation
  Coverage record lists the rule with its source.
- Turning built-in playbooks off turns packs off too.
- Files that do not end in `.json` (this README) are ignored.

## File shape

```json
{
  "playbooks": [
    {
      "id": "HQ-HIDDENVM-01",
      "name": "Virtual machine with its disk files",
      "group": "Hiding",
      "other_explanations": ["Ordinary local virtualization for development or testing."],
      "note": "optional: what the link does and does not prove",
      "shared_key": "Path",
      "episodic": false,
      "require_signal": false,
      "min_steps": 0,
      "steps": [
        {
          "name": "Virtual machine registered",
          "kinds": ["FileSeen"],
          "where": [ { "field": "tag", "op": "equals", "value": "vminv" } ]
        },
        {
          "name": "Disk file in the machine's folder",
          "kinds": ["FileSeen"],
          "where": [ { "field": "tag", "op": "equals", "value": "vmdisk" } ],
          "on": "Path",
          "allow_undated": true,
          "path_rel": "InsidePrev"
        }
      ]
    }
  ]
}
```

Playbook properties: `id`, `name`, `group`, `other_explanations` (1 to 8 strings) are required. `note`,
`shared_key`, `episodic`, `require_signal`, `min_steps` are optional.
`group` is one of `Matches, Hiding, Accounts, Internet, Crypto, Removable, Execution`.

Step 0 (the anchor) takes only `name`, `kinds`, `where`, `allow_undated`. Later steps also take:
`on`, `also` (join slots), `optional`, `within`, `window_minutes`, `distinct`, `from_target`, `unordered`,
`from` (index of an earlier step), `other_volume`, `no_prior`, `path_rel` (`None, FolderOfPrev, InsidePrev`;
needs `on = Path`), `burst_min`, `burst_window_minutes`, `burst_ref` (index of an earlier step).

- `kinds`: 1 to 8 of `Downloaded, Executed, FileSeen, Persisted, Installed, Connected, Listening, LoggedOn,
  LogonFailed, ExplicitLogon, Session, AccountCreated, AccountChanged, GroupChanged, LogCleared,
  ContainerMounted, Opened, DeviceConnected, Deleted, Command, Browsed, Flagged`.
- `on`, `also`, `shared_key`: `Path, Sha1, Vol, Endpoint, Pid, Sid, Name, Group, Actor, Parent, Target,
  NameSize, Fingerprint, User`.

## Conditions (`where`)

`where` is a list of 1 to 16 conditions, all of which must hold (AND). Each is `{field, op, value | values}`.

| Field | Ops |
|---|---|
| `tag`, `family`, `signal`, `path`, `name`, `account`, `endpoint`, `sha1`, `vol`, `pid`, `sid`, `group`, `actor`, `parent`, `user`, `target` | `equals`, `in` (`values`), `contains`, `exists` (`value` true/false, default true), `regex` |
| `traits` | `contains` with one of `Removable, NotTrusted, HasEnd, EndClamped, Risk, NetLogon, JustCreated` |
| `ticks`, `path_depth` | `gt`, `lt` with a whole number |

`equals`, `in` and `contains` ignore case. `regex` is compiled non-backtracking and culture-invariant, at most
256 characters, with a 1 second match timeout (a timeout counts as no match). Lookarounds and backreferences
are not supported and reject the file; write `(?i)` yourself for a case-insensitive match.
`path` is the engine's normalised path key (lower case, forward slashes), not the raw record text.
