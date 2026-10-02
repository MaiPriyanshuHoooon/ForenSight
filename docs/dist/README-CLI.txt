===============================================================================
 ForenSight {{VERSION}} — Command-Line Reference
===============================================================================

 The window and the command line are two front ends over the same engine.
 Anything one can collect, so can the other. Use the command line when you
 want a repeatable, scriptable or scheduled run, or when there is no desktop
 on the machine you are working from.

-------------------------------------------------------------------------------
 1. WHERE THE COMMAND-LINE TOOL IS
-------------------------------------------------------------------------------

 It is deliberately kept out of the main folder so the application is the only
 obvious thing there. It ships with every copy:

   macOS      osx-arm64/cli/ForenSight-cli      (Apple Silicon)
              osx-x64/cli/ForenSight-cli        (Intel)

   Windows    win-x64\cli\ForenSight-cli.exe      (Intel/AMD)
              win-arm64\cli\ForenSight-cli.exe    (ARM)

   Linux      linux-x64/cli/ForenSight-cli        (Intel/AMD)
              linux-arm64/cli/ForenSight-cli      (ARM)

 Open a terminal, change into the ForenSight folder on this drive, and call it
 by that path. Every example below is written from the drive's root folder.

 Double-clicking ForenSight-cli itself does nothing useful: it gets no command,
 prints this usage and the window closes. On macOS, double-click
 ForenSight-CLI.command beside it instead — it opens Terminal already in the
 right folder and leaves the window open for you to type commands.

 macOS / Linux — save yourself the typing:

     cd /Volumes/YOUR-DRIVE/ForenSight            # macOS
     alias fs="$PWD/osx-arm64/cli/ForenSight-cli"
     fs --version

 Windows PowerShell:

     cd D:\ForenSight
     $fs = ".\win-x64\cli\ForenSight-cli.exe"
     & $fs --version

 Everywhere below, "fs" means that binary.

-------------------------------------------------------------------------------
 2. COMMANDS AT A GLANCE
-------------------------------------------------------------------------------

   fs list-modules     What this machine's OS supports and your licence allows
   fs scan             Run a scan and write a report
   fs license          Request, inspect or install a licence
   fs update           Install or roll back a ForenSight version on this drive
   fs search <query>   Re-open a saved content index and query it
   fs filter <query>   Filter a finished scan's facts without re-scanning

 Add --help to any of them for the full option list, which is always the
 authoritative version:

     fs scan --help

-------------------------------------------------------------------------------
 3. LICENSING — THE FULL ROUND TRIP
-------------------------------------------------------------------------------

 3.1 ASK FOR A LICENCE (you, the customer)

     Copy ForenSight onto the drive you will actually use FIRST, then run this
     FROM that drive:

         fs license request --out forensight-request.json

     Email forensight-request.json to your vendor.

     It contains a one-way fingerprint of the drive, the drive's model name,
     your OS version and the tool version. No serial number, nothing secret.

     The command refuses outright if it cannot read the drive, and it warns
     you loudly if you ran it from an internal disk by mistake.

 3.2 INSTALL THE LICENCE YOU ARE SENT

     Save license.forensight into the ForenSight folder, beside the OS
     folders. Then check it:

         fs license status --license ./license.forensight

     You want:  Licence status : Valid  (RUNNABLE)

     Anything else is explained in plain language on the line below it. The
     usual causes:

       SerialMismatch     This licence belongs to a different drive.
       InvalidSignature   The licence was not issued for this build.
       Expired            Past its expiry date. Ask for a renewal.
       ClockBeforeIssue   This computer's clock is set before the licence was
                          issued. Correct the date and time.
       Unreadable         The system would not let ForenSight read the file
                          (on macOS: allow it under Privacy & Security).

 3.3 ISSUE A LICENCE (vendor only, on the offline signing station)

         fs license issue \
            --request  ./forensight-request.json \
            --out      ./license.forensight \
            --provisioning /path/to/production-provisioning.json \
            --licensee "Customer Name" \
            --tier LAB --days 365 \
            --ledger  /path/to/issuance-ledger.csv

     It prints exactly what is about to be signed and waits for you to type
     "yes". Read that summary: the tier and expiry come from your flags, not
     from the customer's file, and there is no way to revoke a mistake.

-------------------------------------------------------------------------------
 4. SCANNING
-------------------------------------------------------------------------------

 Two arguments are always required and have no default:

     --target / -t        What to read (read-only)
     --case-number        Your chain-of-custody reference

 A first scan:

     fs scan --module crossplatform.osmetrics \
             --target / \
             --case-number 2026-CF-0042 \
             --license ./license.forensight

 Results land in cases/2026-CF-0042/ on this drive.

 4.1 CHOOSING WHAT RUNS

     fs list-modules                       See what is available here
     fs scan -m windows.artifacts ...      One module
     fs scan -m browser,deletedfiles ...    Several (comma-separated, no space)
     fs scan -m all ...                     Everything this host supports

     Or use a prepared profile instead of naming modules:

     fs scan --template quick-triage ...
     fs scan --template full-forensic-sweep ...
     fs scan --template usb-device-focus ...

     --module and --template are mutually exclusive. Supply exactly one.

 4.2 LIVE TRIAGE vs LAB MODE

     By default ForenSight runs LIVE TRIAGE: fast, on-scene, high-value
     locations only. This is what you want standing in front of a machine.

     Add --lab for LAB MODE — deep parsing meant to run later, at your desk,
     not on-scene:

     fs scan --lab -m all -t /Volumes/EVIDENCE --case-number 2026-CF-0042 \
             --license ./license.forensight

     Lab Mode alone does not switch everything on. The expensive stages are
     each opt-in on top of it, so you always know what you asked for:

       --content-extraction   Read document text; OCR images and scanned PDFs
       --carve-unallocated    Recover deleted file bodies from free space
       --carve-whole-disk     Carve the whole disk (allocated + free space);
                              turns carving on by itself
       --hash-all             Hash every readable file, not just likely ones

 4.3 OPT-IN FLAGS THAT DO SOMETHING VISIBLE OR SENSITIVE

     These are off by default for a reason. Each is recorded in the report.

       --capture-ram             Capture physical memory. Slow, multi-GB, and
                                 loads a kernel driver on Windows/Linux.
       --wifi-passwords          Read saved Wi-Fi passwords in clear text.
       --bitlocker-recovery-key  Read BitLocker recovery keys (Windows).
       --screenshot              Capture the desktop.

     THESE THREE PUT TRAFFIC ON THE NETWORK from the machine you are
     examining. On a seized machine that is egress you cannot take back, and
     it may appear in the suspect's own logs:

       --external-ip             One HTTPS request to look up the public IP
       --reverse-dns             DNS lookups for observed connections
       --active-network-sweep    Sends packets to other hosts on the LAN

     When you do not pass them, the report records that you deliberately did
     not — so silence is never mistaken for "nothing found".

 4.4 USEFUL EVERYDAY OPTIONS

       -o, --output <dir>     Where results go (default: cases/ on this drive)
       --sidecar <dir>        Where the reference data lives
       --since <days>         Mark older facts stale so the report tucks them
                              away. Nothing is ever deleted.
       --report-fact-cap <n>  Facts inlined per section in report.html
                              (default 5000, 0 = unlimited). facts.json is
                              never capped.

-------------------------------------------------------------------------------
 5. AFTER A SCAN
-------------------------------------------------------------------------------

 FILTER a finished scan's facts. Point it at the facts.json the scan wrote:

     fs filter "bitcoin" --facts ./cases/2026-CF-0042/facts.json

     Add --smart to expand each term through an offline thesaurus, so
     "wallet" also matches crypto / bitcoin / ledger. Every expansion it
     used is printed, so each hit stays explainable.

 SEARCH the full text of documents, from a Lab-Mode run that used
 --content-extraction and exported an index. Point it at that index file:

     fs search "invoice" --index ./cases/2026-CF-0042/content-index.fts.db

     --limit / --offset      Page through hits (default 20 per page)
     -m <module>             Restrict to one module; repeat for several
     --passphrase <pass>     If the index was passphrase-encrypted
     --license <file>        If the index was licence-bound, pass the SAME
                             licence, from the SAME drive, that created it

 Neither command re-reads the machine you examined.

-------------------------------------------------------------------------------
 6. UPDATING THIS DRIVE
-------------------------------------------------------------------------------

 Updates arrive by hand as three files sitting together: the .zip, its
 .manifest, and the .manifest.sig. No download happens; nothing opens a
 socket.

     fs update status                    What is installed, what is current
     fs update apply ./ForenSight-1.0.0-osx-arm64.zip
     fs update rollback                  Go back to the previous version

 apply verifies the signature before it writes anything, then every file
 hash, and only then installs. It never touches your cases/, your sidecar/
 or your licence.

-------------------------------------------------------------------------------
 7. ELEVATION
-------------------------------------------------------------------------------

 Some artifacts are unreadable without administrator rights. ForenSight does
 not pretend otherwise: without elevation it collects what it can and records
 in footprint.json exactly what it could not reach.

     macOS / Linux    sudo fs scan ...
     Windows          run the terminal as Administrator

 Elevation changes what can be READ. It never makes ForenSight write to the
 machine under examination.

-------------------------------------------------------------------------------
 8. EXIT CODES
-------------------------------------------------------------------------------

     0    Completed.
     non-zero  Refused or failed — the reason is printed, not just a code.
               A licence problem always stops the run. No modules run at all,
               rather than some of them running quietly.
