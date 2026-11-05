import json
F = []
def add(m, s, **k): F.append({"ModuleId": m, "SubArtifact": s, "Classification": "SystemContextMetric", "Fields": k, "Severity": None})
XSS = '<img src=x onerror=alert(1)>'
for i in range(30):
    add("mobile.ios", "Call Log", timestamp_utc=f"2026-10-{(i%28)+1:02d}T0{i%9}:15:00Z", direction=["outgoing", "incoming", "missed"][i % 3], counterpart=f"+1555000{i//2:04d}", counterpart_name=XSS if i == 0 else f"Person {i//2}", duration_seconds=str(i * 7), answered="false" if i % 3 == 2 else "true", app=["Phone", "WhatsApp"][i % 2])
for i in range(5):
    add("mobile.ios", "WhatsApp Calls", timestamp_utc=f"2026-10-0{i+1}T10:00:00Z", direction="missed" if i == 0 else "outgoing", duration_seconds="90", answered="true", call_type="video", app="WhatsApp", counterpart="+15550001111", counterpart_name="Alex")
add("mobile.ios", "WhatsApp Group Summary", chat_name="Test Group", group_created_utc="2026-10-01T00:00:00Z", group_created_by="Alex (+15550001111)", last_utc="2026-10-20T00:00:00Z", current_members="Alex (+15550001111); +15550002222 [admin]", former_members="+15550003333; +15550004444", members_removed="+15550003333", members_left="+15550004444", current_members_count="2", former_members_count="2", members_removed_count="1", members_left_count="1")
for who, act, d in [("+15550002222", "member joined or was added", 2), ("+15550003333", "member joined or was added", 2), ("+15550003333", "member removed", 9), ("+15550004444", "member joined or was added", 3), ("+15550004444", "member left", 14)]:
    add("mobile.ios", "WhatsApp Group Events", chat_name="Test Group", action=act, affected_members=who, timestamp_utc=f"2026-10-{d:02d}T08:00:00Z")
add("mobile.ios", "Notes", title="Oct plan", body="Send 50100234567812 balance to the shop " + XSS, folder="Accounts", locked="false", deleted="false", modified_utc="2026-10-12T10:00:00Z", record_id="n1")
add("mobile.ios", "Notes", title="Old note", body="gone", folder="Accounts", locked="false", deleted="true", record_id="n2")
add("mobile.ios", "Notes", title="Locked", body="", folder="Private", locked="true", deleted="false", record_id="n3")
add("crossplatform.piianalyzer", "PII Hit", entityType="BANK_ACCOUNT", matchedValue="50100234567812", sourceSubArtifact="Notes", record_id="n1", contextSnippet="Send 50100234567812 balance", fieldName="body")
add("crossplatform.piianalyzer", "PII Hit", entityType="BANK_ACCOUNT", matchedValue="50100234567812", sourceSubArtifact="Document Content", path="C:/Users/x/Documents/a.txt", contextSnippet="acct 50100234567812 here", fieldName="text_content", occurrenceCount="3")
add("crossplatform.keywords", "Keyword Hit", matchedValue="invoice", sourceSubArtifact="Document Content", path="C:/Users/x/Documents/a.txt", contextSnippet="the invoice is due", fieldName="text_content", listName="k")
add("crossplatform.keywords", "YARA Hit", ruleName="SuspiciousRule", path="C:/x/evil.exe", matchKind="yara")
add("crossplatform.contentextraction", "Document Content", path="C:/Users/x/Documents/a.txt", directory="C:/Users/x/Documents", text_content="Pay the invoice using acct 50100234567812 today.", format="txt")
for n, s in [("Mozilla Firefox", "Installed Applications"), ("Proton VPN", "Installed Applications"), ("Exodus", "Installed Applications"), ("Notepad", "Installed Applications")]:
    add("crossplatform.osmetrics", s, application=n, version="1.0", install_type="user")
add("x", "VPN Apps", app="Mullvad", matched_name="Mullvad", path="C:/p")
add("x", "Known Stalkerware Package", package="com.spy.app", application="SpyApp")
add("x", "USB Device History", name="SanDisk Ultra", device_kind="usb", vendor="SanDisk", serial="4C53", first_seen_utc="2026-10-02T01:00:00Z", last_seen_utc="2026-10-13T01:16:00Z")
add("x", "Bluetooth Devices", name="AirPods", address="AA:BB:CC:DD:EE:FF")
add("x", "Connected Devices (ARP)", ip="10.0.0.5", mac="11:22:33:44:55:66", manufacturer="Acme")
add("x", "Mapped Network Drives", drive_letter="Z:", remote_path="\\\\files\\share")
add("windows.artifacts", "Run Keys", name="Updater", command="C:/Users/x/AppData/up.exe", hive="HKCU", risk_indicator="Runs from AppData")
add("windows.artifacts", "Scheduled Tasks", task_name="Nightly", trigger_summary="Daily at 02:00", exec_command="a.exe")
add("windows.artifacts", "Scheduled Tasks", task_name="OnBoot", trigger_summary="At system startup", exec_command="b.exe")
add("windows.eventlogs", "Service Installs", data_ServiceName="Svc", data_ImagePath="C:/s.exe")
add("linux.artifacts", "Persistence (cron)", entry="@reboot /tmp/x.sh", source_file="/etc/crontab")
add("linux.artifacts", "Persistence (cron)", entry="*/5 * * * * curl x", source_file="/etc/crontab")
add("linux.artifacts", "Persistence (systemd units)", unit_name="foo.service", wanted_by="multi-user.target", exec_start="/usr/bin/foo", scope="system")
add("linux.artifacts", "Persistence (XDG autostart)", name="Zoom", exec="zoom")
add("linux.artifacts", "Persistence (rc.local)", entry="/opt/rc.sh")
add("macos.artifacts", "Persistence (On-Disk Catalog)", type="LaunchAgent", name="com.a", program="/Users/x/a", run_at_load="true")
add("linux.artifacts", "Persistence (Live Snapshot)", type="cron job", name="j", target="/t")
add("linux.artifacts", "Persistence Path Evasion", subject="/tmp/.hidden", signals="hidden", note="n")
for d in range(1, 29):
    add("x", "Activity Day", account="u", day_utc=f"2026-10-{d:02d}", total_acts=str((d * 37) % 90 + 1), quarter_hour_counts=",".join(str((d * q) % 5) for q in range(96)))
add("x", "Unusual-Hours Activity", app="Tool", local_hour="03:00", first_session_utc="2026-10-05T03:00:00Z", last_session_utc="2026-10-05T03:30:00Z", risk="Medium")
for d in (3, 3, 9):
    add("windows.eventlogs", "Logon Events", time_created_utc=f"2026-10-{d:02d}T22:10:00Z", data_TargetUserName="bob", logon_type="2")
add("mobile.ios", "Calendar", start_utc="2026-10-11T09:00:00Z", title="Meet")
json.dump(F, open(__file__.replace("make-batch-b-fixture.py", "batch-b-fixture.json"), "w"), indent=1)
