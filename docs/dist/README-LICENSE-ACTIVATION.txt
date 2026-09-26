===============================================================================
 ForenSight — Activation
===============================================================================

 Getting your licence, in four steps. Allow one working day for the reply.

 Your licence is locked to ONE physical drive. Everything below assumes
 ForenSight is already on the drive you intend to use in the field, and that
 you are running it from there.

-------------------------------------------------------------------------------
 STEP 1 — GENERATE A REQUEST
-------------------------------------------------------------------------------

 IN THE APPLICATION

   1. Start ForenSight.
        macOS    double-click ForenSight.app
        Windows  double-click ForenSight.exe
        Linux    run ./ForenSight

   2. Click "Licensing" in the left sidebar.

   3. Find the card "Generate a licence request". Check the drive shown
      against the drive you are actually holding — see STEP 2.

   4. Click "Generate request…" and save the file.

 ON THE COMMAND LINE

   Open a terminal in the ForenSight folder on the drive and run one of:

     macOS, Apple Silicon
       ./osx-arm64/cli/ForenSight-cli license request --out forensight-request.json

     macOS, Intel
       ./osx-x64/cli/ForenSight-cli license request --out forensight-request.json

     Windows (PowerShell)
       .\win-x64\cli\ForenSight-cli.exe license request --out forensight-request.json

     Linux
       ./linux-x64/cli/ForenSight-cli license request --out forensight-request.json

     On an ARM machine use win-arm64 or linux-arm64 instead.

-------------------------------------------------------------------------------
 STEP 2 — CHECK THE DRIVE IT NAMED, BEFORE YOU SEND
-------------------------------------------------------------------------------

 The request names the drive it bound to, for example:

     medium : Samsung PSSD T7, 500.11 GB, USB

 Read that line. It must be the drive ForenSight will live on in the field.

 If it instead says something like

     medium : APPLE SSD AP0256Q, 245.11 GB, internal or direct-attached

 you ran it from your computer's own disk. The licence you receive would only
 work there. Copy ForenSight to the field drive, run it from there, and
 generate the request again.

 This is the single most common reason an activation has to be redone.

-------------------------------------------------------------------------------
 STEP 3 — EMAIL THE REQUEST TO YOUR VENDOR
-------------------------------------------------------------------------------

 Attach forensight-request.json. Include your organisation name and, if you
 have one, your purchase or PO reference.

 WHAT IS IN THE FILE — nothing confidential:

     fingerprint    a one-way hash of the drive's controller serial
     medium         the drive's model name and size
     host_os        your operating system version
     tool_version   which ForenSight build produced it
     requested_utc  when

 Your drive's real serial number is NOT in the file and cannot be worked back
 out of the fingerprint. Ordinary email is fine.

-------------------------------------------------------------------------------
 STEP 4 — INSTALL THE LICENCE YOU RECEIVE
-------------------------------------------------------------------------------

 You will be sent a single file: license.forensight

   IN THE APPLICATION
     Licensing → "Import licence…" → choose the file.

   BY HAND
     Copy it into the ForenSight folder, beside the OS folders — the same
     level as README.txt. Do not put it inside osx-arm64/ or win-x64/.

 CONFIRM IT:

   In the app, the Licensing screen shows the status.

   Or on the command line:

     ./osx-arm64/cli/ForenSight-cli license status --license ./license.forensight

   You want:

     Licence status : Valid  (RUNNABLE)

 That is it. The drive now works offline, permanently, with no activation
 server and no further contact with anyone.

-------------------------------------------------------------------------------
 IF IT DOES NOT SAY "Valid"
-------------------------------------------------------------------------------

 The status line always names the reason. The four you might see:

   SerialMismatch
       This licence belongs to a different drive. Either it is on the wrong
       drive, or the request was generated from somewhere else. Redo STEP 1
       from the correct drive and ask for a re-issue.

   InvalidSignature
       The licence was not issued for this build of ForenSight, or the file
       was altered in transit. Ask your vendor to send it again.

   Expired
       Past its expiry date. Ask for a renewal; the process is the same.

   NotFound
       ForenSight cannot see the file. Check it is named exactly
       license.forensight and sits beside README.txt, not inside an OS folder.

-------------------------------------------------------------------------------
 THINGS WORTH KNOWING
-------------------------------------------------------------------------------

 * One licence, one drive. Copying ForenSight to a second drive needs a
   second licence — the copy will refuse to run.

 * Moving the drive between computers is fine. The licence follows the
   DRIVE, not the machine you plug it into.

 * Re-formatting or replacing the drive breaks the binding. You will need a
   new request and a new licence.

 * There is no online activation, no account, and no telephone home. Once
   licensed, the drive works in a sealed evidence room forever.

 * Keep a copy of license.forensight somewhere safe. Your vendor can re-issue
   it, but that is a round trip you will not want mid-case.
