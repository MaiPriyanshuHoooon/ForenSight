#!/usr/bin/env bash
# Supplement to seed-linux.sh — covers every collector/analyzer added AFTER 2026-08-17.
# Typed entity engine, whole-home document sweep, torrent resume stores, deep browser
# artifacts, live-IoC enrichment (geo/ASN/PTR, duplicate MAC, extension spoofing), auditd.
set -o pipefail

if [[ "${1:-}" != "--yes" ]]; then
  echo "seed-linux-extra.sh --yes    (run AFTER seed-linux.sh, on a DISPOSABLE VM only)"; exit 2
fi
[[ $EUID -eq 0 ]] || { echo "must run as root (sudo $0 --yes)"; exit 2; }

PRIMARY="${SUDO_USER:-}"
[[ -z "$PRIMARY" || "$PRIMARY" == "root" ]] && PRIMARY="$(awk -F: '$3>=1000 && $3<65534 {print $1; exit}' /etc/passwd)"
PRIMARY_HOME="$(getent passwd "$PRIMARY" | cut -d: -f6)"
U2="evidence2"; U2_HOME="/home/$U2"
SKIPPED=()
step() { printf '\n=== %s\n' "$*"; }
ok()   { printf '  [ok]   %s\n' "$*"; }
skip() { printf '  [SKIP] %s\n' "$*"; SKIPPED+=("$*"); }
have() { command -v "$1" >/dev/null 2>&1; }

step "1. typed-entity document corpus (checksum-VALID identifiers, so Medium->High promotion fires)"
python3 - "$PRIMARY_HOME" "$U2_HOME" <<'PY'
import os, sys, zipfile, datetime

homes = sys.argv[1:3]

LEDGER = """CONFIDENTIAL - settlement ledger, do not circulate
Contact: raj.kapoor@example.com / meena.iyer@example.org / accounts@example.net
Phones: +91 98765 43210, +91 91234 56780, +1 (415) 555-0142
UPI VPAs: raj@okhdfcbank, meena.iyer@ybl, 9876543210@paytm
UPI link: upi://pay?pa=raj@okhdfcbank&pn=Raj%20Kapoor&am=250000&cu=INR
Aadhaar: 2345 6789 0124 and 9876 5432 1096 (KYC on file)
Second KYC batch: 345678901238
PAN: AAPFU0939F, ABCPE1234K, holder PAN ABCPK5678L
GSTIN: 27AAPFU0939F1ZV, 29ABCDE1234F2ZV, 07AAACH7409R1Z3
IFSC: HDFC0001234, ICIC0005678, SBIN0011223
A/c no: 502010012345678, account number 91234567890123
IBAN: GB82WEST12345698765432, DE89370400440532013000
SWIFT code: HDFCINBBXXX   BIC: ICICINBBCTS
Cards on file: 4111 1111 1111 1111 exp 09/28 cvv 123
             5500 0000 0000 0004 exp 01/29
             378282246310005 (amex), 6073841234567895 (rupay)
Passport no: M1234567, second holder P7654321
Device IMEIs: 490154203237518, 352099001761481
SIM ICCID: 8944703100012345673
Payment links: https://rzp.io/l/seedpay1  https://paypal.me/seedoperator
Gateway keys: rzp_live_A1b2C3d4E5f6G7 and sk_live_51HxYzAbCdEfGhIjKlMnOpQr
Wallets: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa (settlement)
         bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq
         0x742d35Cc6634C0532925a3b844Bc454e4438f44e (treasury)
         TN3W4H6rK2ce4vX9YnFQHwKENnHjoxb3m9 (tron)
Meeting point 19.0759837, 72.8776559 - dead drop, cash courier pickup
Route via hawala desk; mule account opened at shell company; proceeds of crime staged offshore trust
Server 203.0.113.44, node 198.51.100.7, adapter 00:1B:44:11:3A:B7
"""

MEMO = """Internal memo - restructuring
The encrypted container on the desktop holds the second ledger.
Use the burner phone for the courier, not the office line.
Layering step: mule account -> shell company -> offshore trust.
Counterparty PAN ABCPE1234K, GSTIN 29ABCDE1234F2ZV.
Wire to IBAN DE89370400440532013000, SWIFT code HDFCINBBXXX.
Settlement wallet 0x742d35Cc6634C0532925a3b844Bc454e4438f44e.
Aadhaar of nominee 9876 5432 1096. Passport no M1234567.
"""

CSV = ("name,email,phone,aadhaar,pan,card,upi,wallet\n"
       "Raj Kapoor,raj.kapoor@example.com,+91 98765 43210,234567890124,AAPFU0939F,4111111111111111,raj@okhdfcbank,1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\n"
       "Meena Iyer,meena.iyer@example.org,+91 91234 56780,987654321096,ABCPE1234K,5500000000000004,meena.iyer@ybl,bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\n"
       "Arjun Nair,arjun.nair@example.net,+91 70123 45678,345678901238,ABCPK5678L,378282246310005,9876543210@paytm,0x742d35Cc6634C0532925a3b844Bc454e4438f44e\n")

JSONDOC = """{
  "case": "settlement-2026",
  "operator": {"email": "accounts@example.net", "upi": "raj@okhdfcbank"},
  "kyc": [{"aadhaar": "234567890124", "pan": "AAPFU0939F", "passport": "M1234567"}],
  "banking": {"ifsc": "HDFC0001234", "iban": "GB82WEST12345698765432", "swift": "HDFCINBBXXX"},
  "cards": ["4111111111111111", "5500000000000004"],
  "wallets": ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"],
  "aws_key": "AKIAIOSFODNN7EXAMPLE",
  "note": "hawala leg settles Friday"
}
"""

APPLOG = """2026-08-20 09:14:02 INFO  payment accepted card=4111111111111111 upi=raj@okhdfcbank
2026-08-20 09:14:07 INFO  kyc verified aadhaar=234567890124 pan=AAPFU0939F
2026-08-20 09:15:44 WARN  payout to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e flagged
2026-08-20 09:16:01 INFO  peer 203.0.113.44 authenticated as burner
2026-08-20 09:20:33 ERROR transfer to IBAN GB82WEST12345698765432 rejected
"""

RTF = (r"{\rtf1\ansi\deff0{\fonttbl{\f0 Helvetica;}}\f0\fs24 " +
       r"Deed of settlement.\par Holder PAN AAPFU0939F, Aadhaar 2345 6789 0124.\par " +
       r"Remit to IBAN GB82WEST12345698765432, SWIFT code HDFCINBBXXX.\par " +
       r"Card on file 4111 1111 1111 1111. Wallet bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq.\par " +
       r"Courier paid in cash; hawala desk confirms.\par}")

EML = """From: Raj Kapoor <raj.kapoor@example.com>
To: Meena Iyer <meena.iyer@example.org>
Cc: accounts@example.net
Subject: Re: settlement instructions (do not forward)
Date: Thu, 20 Aug 2026 09:32:11 +0530
Message-ID: <seed-20260820-0932@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Confirmed. Send the balance to IBAN GB82WEST12345698765432, SWIFT code HDFCINBBXXX.
Backup rail is UPI raj@okhdfcbank, or the wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.
KYC pack attached earlier: Aadhaar 2345 6789 0124, PAN AAPFU0939F, passport no M1234567.
Card 4111 1111 1111 1111 is still live. Use the burner phone +91 98765 43210 only.
The hawala leg clears Friday; keep the mule account under the reporting threshold.
"""

def docx(path, paragraphs):
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
          '</Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '</Relationships>')
    def esc(s):
        return s.replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')
    body = ''.join('<w:p><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>' % esc(p) for p in paragraphs)
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           '<w:body>%s</w:body></w:document>' % body)
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml', ct); z.writestr('_rels/.rels', rels)
        z.writestr('word/document.xml', doc)

def xlsx(path, rows):
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
          '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
          '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
          '</Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            '</Relationships>')
    wbrels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
              '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
              '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
              '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>'
              '</Relationships>')
    wb = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
          'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
          '<sheets><sheet name="Ledger" sheetId="1" r:id="rId1"/></sheets></workbook>')
    strings, index = [], {}
    def sid(v):
        if v not in index:
            index[v] = len(strings); strings.append(v)
        return index[v]
    def esc(s):
        return s.replace('&','&amp;').replace('<','&lt;').replace('>','&gt;')
    xml_rows = []
    for r, row in enumerate(rows, start=1):
        cells = ''.join('<c r="%s%d" t="s"><v>%d</v></c>' % (chr(64+c), r, sid(v))
                        for c, v in enumerate(row, start=1))
        xml_rows.append('<row r="%d">%s</row>' % (r, cells))
    sheet = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             '<sheetData>%s</sheetData></worksheet>' % ''.join(xml_rows))
    ss = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="%d" uniqueCount="%d">%s</sst>'
          % (len(strings), len(strings), ''.join('<si><t xml:space="preserve">%s</t></si>' % esc(s) for s in strings)))
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml', ct); z.writestr('_rels/.rels', rels)
        z.writestr('xl/workbook.xml', wb); z.writestr('xl/_rels/workbook.xml.rels', wbrels)
        z.writestr('xl/worksheets/sheet1.xml', sheet); z.writestr('xl/sharedStrings.xml', ss)

def pdf(path, lines):
    # Minimal one-page PDF with a real content stream, so the PDF text extractor has work to do.
    content = "BT /F1 10 Tf 40 750 Td 14 TL\n" + "".join(
        "(%s) Tj T*\n" % l.replace('\\','').replace('(','').replace(')','') for l in lines) + "ET"
    objs = []
    objs.append("<</Type/Catalog/Pages 2 0 R>>")
    objs.append("<</Type/Pages/Kids[3 0 R]/Count 1>>")
    objs.append("<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>")
    objs.append("<</Length %d>>stream\n%s\nendstream" % (len(content), content))
    objs.append("<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>")
    out = "%PDF-1.4\n"; offsets = []
    for i, o in enumerate(objs, start=1):
        offsets.append(len(out)); out += "%d 0 obj\n%s\nendobj\n" % (i, o)
    xref = len(out)
    out += "xref\n0 %d\n0000000000 65535 f \n" % (len(objs)+1)
    for off in offsets: out += "%010d 00000 n \n" % off
    out += "trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (len(objs)+1, xref)
    open(path, 'wb').write(out.encode('latin-1'))

rows = [r.split(',') for r in CSV.strip().split('\n')]
for h in homes:
    if not os.path.isdir(h):
        continue
    D = lambda *p: os.path.join(h, *p)
    for d in ('Documents', 'Desktop', 'Downloads', 'Dropbox', 'Documents/kyc-pack'):
        os.makedirs(D(*d.split('/')), exist_ok=True)
    open(D('Documents', 'settlement-ledger.txt'), 'w').write(LEDGER)
    open(D('Documents', 'restructuring-memo.md'), 'w').write(MEMO)
    open(D('Documents', 'kyc-pack', 'customers.csv'), 'w').write(CSV)
    open(D('Documents', 'kyc-pack', 'case-config.json'), 'w').write(JSONDOC)
    open(D('Desktop', 'payments-service.log'), 'w').write(APPLOG)
    open(D('Desktop', 'deed-of-settlement.rtf'), 'w').write(RTF)
    open(D('Downloads', 'settlement-instructions.eml'), 'w').write(EML)
    docx(D('Documents', 'counterparty-agreement.docx'), MEMO.strip().split('\n') + LEDGER.strip().split('\n'))
    xlsx(D('Documents', 'kyc-pack', 'payout-ledger.xlsx'), rows)
    pdf(D('Downloads', 'bank-statement-aug.pdf'), LEDGER.strip().split('\n')[:26])
    pdf(D('Dropbox', 'shared-invoice.pdf'), MEMO.strip().split('\n'))
    open(D('Dropbox', 'sync-notes.txt'), 'w').write(LEDGER)
    print("  [ok]   entity corpus written under", h)
PY

step "2. OCR target — an IMAGE that only OCR can read (Lab mode)"
python3 - "$PRIMARY_HOME" "$U2_HOME" <<'PY'
import os, sys
try:
    from PIL import Image, ImageDraw, ImageFont
except ImportError:
    print("  [SKIP] python3-PIL absent — no OCR-only image"); raise SystemExit(0)
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
lines = [
    "SCANNED KYC RECORD - PAGE 1 OF 1",
    "",
    "Name     : Raj Kapoor",
    "Aadhaar  : 2345 6789 0124",
    "PAN      : AAPFU0939F",
    "Passport : M1234567",
    "Mobile   : +91 98765 43210",
    "Email    : raj.kapoor@example.com",
    "UPI VPA  : raj@okhdfcbank",
    "Card     : 4111 1111 1111 1111",
    "IFSC     : HDFC0001234",
    "IBAN     : GB82WEST12345698765432",
    "Wallet   : 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    "",
    "Remarks  : hawala desk settlement, cash courier",
]
for h in sys.argv[1:3]:
    if not os.path.isdir(h): continue
    for sub, name in (("Pictures", "scanned-kyc-card.png"), ("Documents", "scan-0007.tiff")):
        os.makedirs(os.path.join(h, sub), exist_ok=True)
        img = Image.new("RGB", (1000, 560), "white")
        d = ImageDraw.Draw(img)
        try: f = ImageFont.truetype(FONT, 26)
        except Exception: f = ImageFont.load_default()
        for i, l in enumerate(lines):
            d.text((36, 24 + i*34), l, fill="black", font=f)
        img.save(os.path.join(h, sub, name))
    print("  [ok]   OCR images written under", h)
PY

step "3. torrent resume stores (qBittorrent BT_backup + Transmission resume)"
python3 - "$PRIMARY_HOME" "$U2_HOME" <<'PY'
import os, sys

def enc(v):
    if isinstance(v, bool): v = int(v)
    if isinstance(v, int): return b"i%de" % v
    if isinstance(v, str): v = v.encode()
    if isinstance(v, bytes): return b"%d:%s" % (len(v), v)
    if isinstance(v, list): return b"l" + b"".join(enc(x) for x in v) + b"e"
    if isinstance(v, dict):
        return b"d" + b"".join(enc(k) + enc(v[k]) for k in sorted(v)) + b"e"
    raise TypeError(v)

QB = [
    ("3f7a1c9e0b25d84f6a1382c05e97bd41a6f0c3d2", {
        "qBt-name": "Ubuntu-26.04-desktop-arm64.iso",
        "qBt-savePath": "/home/USER/Downloads/torrents",
        "total_downloaded": 4823449600, "total_uploaded": 9646899200,
        "added_time": 1755300000, "completed_time": 1755303600,
        "last_seen_complete": 1756000000, "seeding_time": 700000,
        "qBt-ratioLimit": -2, "active_time": 720000}),
    ("a91b3d5c7e0f2846b1d93f70c4a25e8d60937fb1", {
        "qBt-name": "case-archive-2026-restricted.rar",
        "qBt-savePath": "/home/USER/Downloads/torrents",
        "total_downloaded": 2147483648, "total_uploaded": 6442450944,
        "added_time": 1756100000, "completed_time": 1756110000,
        "last_seen_complete": 1756400000, "seeding_time": 290000,
        "active_time": 300000}),
    ("c05e97bd41a6f0c3d23f7a1c9e0b25d84f6a1382", {
        "qBt-name": "leaked-customer-db-2026.tar.zst",
        "qBt-savePath": "/media/usb-seed",
        "total_downloaded": 858993459, "total_uploaded": 3435973836,
        "added_time": 1756500000, "completed_time": 1756505000,
        "last_seen_complete": 1756600000, "seeding_time": 95000,
        "active_time": 100000}),
]
TR = [
    ("linux-mint-cinnamon.6a1382c05e97bd41", {
        "name": "linux-mint-22-cinnamon.iso", "destination": "/home/USER/Downloads",
        "downloaded": 2952790016, "uploaded": 1476395008,
        "added-date": 1755400000, "done-date": 1755405000, "activity-date": 1756200000}),
    ("payout-spreadsheets.b1d93f70c4a25e8d", {
        "name": "payout-spreadsheets-2026.zip", "destination": "/home/USER/Documents",
        "downloaded": 104857600, "uploaded": 524288000,
        "added-date": 1756300000, "done-date": 1756301000, "activity-date": 1756550000}),
]
for h in sys.argv[1:3]:
    if not os.path.isdir(h): continue
    qb = os.path.join(h, ".local/share/qBittorrent/BT_backup")
    tr = os.path.join(h, ".config/transmission/resume")
    os.makedirs(qb, exist_ok=True); os.makedirs(tr, exist_ok=True)
    for ih, d in QB:
        d = {k: (v.replace("/home/USER", h) if isinstance(v, str) else v) for k, v in d.items()}
        open(os.path.join(qb, ih + ".fastresume"), "wb").write(enc(d))
    for nm, d in TR:
        d = {k: (v.replace("/home/USER", h) if isinstance(v, str) else v) for k, v in d.items()}
        open(os.path.join(tr, nm + ".resume"), "wb").write(enc(d))
    print("  [ok]   %d qBittorrent + %d Transmission resume records under %s" % (len(QB), len(TR), h))
PY

step "4. cloud-sync + messaging + gaming app state"
for h in "$PRIMARY_HOME" "$U2_HOME"; do
  [[ -d "$h" ]] || continue
  mkdir -p "$h/.config/Signal" "$h/.local/share/TelegramDesktop/tdata" \
           "$h/.steam/steam/config" "$h/.local/share/Steam/userdata/76561198000000001" \
           "$h/snap/discord" "$h/.config/discord" "$h/Nextcloud" "$h/OneDrive"
  echo '{"lastLaunch":"2026-08-28T19:04:00Z"}' > "$h/.config/Signal/config.json"
  head -c 4096 /dev/urandom > "$h/.local/share/TelegramDesktop/tdata/key_datas"
  cat > "$h/.steam/steam/config/loginusers.vdf" <<'VDF'
"users"
{
	"76561198000000001"
	{
		"AccountName"		"seed_operator"
		"PersonaName"		"burner"
		"MostRecent"		"1"
		"Timestamp"		"1756400000"
	}
}
VDF
  echo "synced copy" > "$h/Nextcloud/ledger-copy.txt"
  cp "$h/Documents/settlement-ledger.txt" "$h/OneDrive/" 2>/dev/null
done
ok "Signal/Telegram/Steam/Nextcloud/OneDrive state written"

step "5. real browser artifacts (History, Top Sites, cookies, autofill, cache, sessions)"
SITES=(https://www.wikipedia.org/ https://ubuntu.com/ https://github.com/ https://www.kernel.org/
       https://www.coinbase.com/ https://www.kraken.com/ https://www.binance.com/
       https://proton.me/ https://www.torproject.org/ https://duckduckgo.com/?q=hawala+settlement
       https://www.bbc.com/news https://news.ycombinator.com/)
if have chromium; then
  PROFILE="$PRIMARY_HOME/snap/chromium/common/chromium"
  for url in "${SITES[@]}"; do
    sudo -u "$PRIMARY" timeout 40 chromium --headless=new --no-sandbox --disable-gpu \
      --user-data-dir="$PROFILE" --virtual-time-budget=6000 --dump-dom "$url" >/dev/null 2>&1
  done
  ok "chromium visited ${#SITES[@]} live sites -> $PROFILE"
else
  skip "chromium absent — no Chromium history/top-sites/cookies"
fi
if have firefox; then
  sudo -u "$PRIMARY" timeout 90 firefox --headless --screenshot /dev/null https://www.wikipedia.org/ >/dev/null 2>&1
  for url in https://ubuntu.com/ https://www.torproject.org/ https://www.coinbase.com/; do
    sudo -u "$PRIMARY" timeout 60 firefox --headless --screenshot /dev/null "$url" >/dev/null 2>&1
  done
  ok "firefox profile created under $PRIMARY_HOME/.mozilla/firefox"
else
  skip "firefox absent — no Gecko places.sqlite"
fi

step "6. live-IoC enrichment surface (ESTABLISHED sockets, spoofed extension, duplicate MAC)"
cat > /var/tmp/seed-holder.py <<'PY'
import socket, time, sys
targets = [("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443), ("208.67.222.222", 443)]
socks = []
for host, port in targets:
    try:
        s = socket.create_connection((host, port), timeout=5); socks.append(s)
    except OSError:
        pass
time.sleep(7200)
PY
setsid python3 /var/tmp/seed-holder.py >/dev/null 2>&1 </dev/null &
ok "outbound ESTABLISHED sockets held open (geo/ASN/PTR enrichment surface)"

cp /bin/sleep "$PRIMARY_HOME/Downloads/quarterly-report.pdf" 2>/dev/null
chmod 755 "$PRIMARY_HOME/Downloads/quarterly-report.pdf"
setsid "$PRIMARY_HOME/Downloads/quarterly-report.pdf" 7200 >/dev/null 2>&1 </dev/null &
ok "ELF running under a .pdf name (extension-spoofing detector)"

cp /bin/sleep /dev/shm/.cache-helper 2>/dev/null && chmod 755 /dev/shm/.cache-helper \
  && setsid /dev/shm/.cache-helper 7200 >/dev/null 2>&1 </dev/null & 
ok "process running from /dev/shm (memory-backed exec IoC)"

if ip link add seeddup0 type dummy 2>/dev/null; then
  ip link add seeddup1 type dummy 2>/dev/null
  ip link set seeddup0 address 02:11:22:33:44:55 2>/dev/null
  ip link set seeddup1 address 02:11:22:33:44:55 2>/dev/null
  ip link set seeddup0 up 2>/dev/null; ip link set seeddup1 up 2>/dev/null
  ok "duplicate MAC 02:11:22:33:44:55 on seeddup0/seeddup1"
else
  skip "dummy interfaces unavailable — duplicate-MAC flag untested"
fi

step "7. auditd (LinuxAuditCollector had nothing to read on the last run)"
if have auditctl; then
  ok "auditd already installed"
else
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq auditd audispd-plugins >/dev/null 2>&1 \
    && ok "auditd installed" || skip "auditd install failed — LinuxAuditCollector stays empty"
fi
if have auditctl; then
  systemctl start auditd >/dev/null 2>&1
  auditctl -w /etc/shadow -p rwa -k forensight-shadow >/dev/null 2>&1
  auditctl -w /etc/passwd -p wa -k forensight-passwd >/dev/null 2>&1
  auditctl -a always,exit -F arch=b64 -S execve -F path=/usr/bin/wget -k forensight-exec >/dev/null 2>&1
  head -c 1 /etc/shadow >/dev/null 2>&1; touch -a /etc/passwd 2>/dev/null
  have wget && wget -q -O /dev/null http://localhost:1 2>/dev/null
  ok "audit rules installed and fired -> /var/log/audit/audit.log"
fi

step "8. more journald / auth volume"
for i in 1 2 3 4 5 6; do
  sudo -u "$PRIMARY" ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=3 \
    "badactor$i@localhost" true >/dev/null 2>&1
done
su - "$U2" -c "id" >/dev/null 2>&1
have logger && logger -p auth.warning -t forensight-seed "seed-extra completed on $(hostname)"
have systemd-cat && echo "forensight seed-extra marker" | systemd-cat -t forensight-seed -p warning
systemctl restart systemd-journald >/dev/null 2>&1
ok "failed logons + syslog/journald markers emitted"

step "9. package churn (dpkg history)"
if getent hosts archive.ubuntu.com >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sl cmatrix >/dev/null 2>&1 \
    && DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq sl >/dev/null 2>&1 \
    && ok "apt install+remove recorded in /var/log/dpkg.log and history.log" \
    || skip "apt churn failed"
else
  skip "no network — package churn skipped"
fi

step "10. ownership repair"
chown -R "$PRIMARY":"$(id -gn "$PRIMARY")" "$PRIMARY_HOME" 2>/dev/null
[[ -d "$U2_HOME" ]] && chown -R "$U2":"$(id -gn "$U2")" "$U2_HOME" 2>/dev/null
ok "homes owned by their users again"

step "SUMMARY"
if [[ ${#SKIPPED[@]} -eq 0 ]]; then echo "  nothing skipped"
else printf '  skipped: %s\n' "${SKIPPED[@]}"; fi
