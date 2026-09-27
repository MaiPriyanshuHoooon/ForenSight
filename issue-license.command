#!/usr/bin/env bash
# Double-click to issue a customer licence on THIS signing Mac. Native pickers collect the answers, then
# the real `license issue` CLI shows its summary and waits for you to type 'yes' — it signs nothing sooner.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")" && pwd)
PROV="$ROOT/production-anchors/production-provisioning.json"
LEDGER="$ROOT/production-anchors/issuance-ledger.csv"

# AppleScript helpers; 'activate' brings each dialog forward so the text field has the caret; answers pass as argv so a customer name can never be read as script.
ask() { osascript - "$@" <<'OSA'
on run argv
  activate
  return text returned of (display dialog (item 1 of argv) default answer (item 2 of argv) with title "ForenSight licence")
end run
OSA
}
pick() { osascript - "$@" <<'OSA'
on run argv
  activate
  return POSIX path of (choose file with prompt (item 1 of argv) of type {"json", "public.json"})
end run
OSA
}
choose() { osascript -e 'activate' -e 'return item 1 of (choose from list {"FULL","STANDARD","BASIC"} with title "ForenSight licence" with prompt "Feature tier:" default items {"FULL"})'; }
yesno() { osascript - "$@" <<'OSA'
on run argv
  activate
  return button returned of (display dialog (item 1 of argv) buttons {"No", "Yes"} default button "No" with title "ForenSight licence")
end run
OSA
}
save() { osascript - "$@" <<'OSA'
on run argv
  activate
  return POSIX path of (choose file name with prompt "Save the signed licence as:" default name "license.forensight" default location (POSIX file (item 1 of argv)))
end run
OSA
}

[ -f "$PROV" ] || { echo "No signing key at $PROV — this Mac is not the signing station. Nothing issued."; exit 1; }

echo "ForenSight licence issuing — answer the dialogs; cancel any of them to stop."
REQUEST=$(pick "Choose the customer's forensight-request.json:")
LICENSEE=$(ask "Licensee (customer / agency name, recorded in the licence and the ledger):" "")
TIER=$(choose)
[ "$TIER" = "false" ] && { echo "Cancelled."; exit 1; }
DAYS=$(ask "Validity in days (1–3650). There is no revocation — keep it as short as the contract allows:" "365")
LE=()
[ "$(yesno "Mark LE-verified? Only for a law-enforcement customer you have verified — unlocks the LE-only modules.")" = "Yes" ] && LE=(--le-verified)
OUT=$(save "$(dirname "$REQUEST")")

cd "$ROOT"
dotnet run --project src/ForenSight.Cli -c Release -v quiet -- license issue \
  --request "$REQUEST" --provisioning "$PROV" --ledger "$LEDGER" \
  --licensee "$LICENSEE" --tier "$TIER" --days "$DAYS" ${LE[@]+"${LE[@]}"} --out "$OUT"
