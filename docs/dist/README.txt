===============================================================================
 ForenSight {{VERSION}} — Digital Forensics On-Site Triage Tool
===============================================================================

 Read-only. Offline-first. Nothing on this drive ever contacts the internet
 during a scan.

-------------------------------------------------------------------------------
 1. WHAT IS ON THIS DRIVE
-------------------------------------------------------------------------------

   ForenSight/
     osx-arm64/      macOS, Apple Silicon (M1/M2/M3/M4)
     osx-x64/        macOS, Intel
     win-x64/        Windows 10/11, 64-bit Intel/AMD
     win-arm64/      Windows 11 on ARM (Snapdragon, Surface Pro X/11)
     linux-x64/      Linux, 64-bit Intel/AMD
     linux-arm64/    Linux on ARM (Raspberry Pi 4/5, Ampere, Graviton)
     sidecar/        Reference data the tool reads (see section 5)
     cases/          Where your scan results are written
     license.forensight   Your licence file
     README.txt                     This file
     README-LICENSE-ACTIVATION.txt  How to get your licence
     README-CLI.txt                 Command-line reference

 Each OS folder holds the application plus a cli/ folder with the
 command-line version. See README-CLI.txt.

 Use the folder that matches the machine you are examining. You do not need
 to install anything.

-------------------------------------------------------------------------------
 2. STARTING FORENSIGHT
-------------------------------------------------------------------------------

 macOS      Open osx-arm64 (or osx-x64 on an Intel Mac) and double-click
            ForenSight.app

 Windows    Open win-x64 (win-arm64 on an ARM PC) and double-click
            ForenSight.exe

 Linux      Open linux-x64 (linux-arm64 on ARM) and run ./ForenSight

            ON A MINIMAL OR SERVER INSTALL the window may not open, because
            the desktop graphics libraries are not present. ForenSight says so
            and names the one it is missing. Install them with:

                Debian/Ubuntu   sudo apt install libx11-6 libfontconfig1 libice6 libsm6
                Fedora/RHEL     sudo dnf install libX11 fontconfig libICE libSM

            These are NOT shipped on purpose. libX11 talks to your machine's
            own X server and libfontconfig reads /etc/fonts, so a bundled copy
            breaks the systems it was meant to help. Any normal desktop
            already has them.

            On a machine with no desktop at all, use the command-line tool
            instead — see README-CLI.txt. It needs none of this.

            For the logo in your applications menu and dock, run this once
            ON YOUR OWN WORKSTATION ONLY:
                cd linux-x64/desktop && ./install-icons.sh
            It installs under ~/.local — no root, and nothing is written to
            this drive. Never run it on a machine you are examining: ~/.local
            there is the evidence. Undo with ./install-icons.sh --uninstall.

 That is the whole product. Everything else in those folders is a support
 library the application needs — see section 6.

 FIRST RUN — WHAT YOUR OPERATING SYSTEM WILL ASK
 -----------------------------------------------
 This build is not yet signed by Apple or Microsoft, so each system asks you
 to confirm it once. ForenSight then asks for administrator rights itself:
 without them, saved Wi-Fi history, other users' files, raw disk reads and
 deleted-file recovery are collected partially or not at all.

 macOS
   1. Double-click ForenSight.app. macOS says it "could not verify" it.
      Click Done.
   2. Open System Settings > Privacy & Security, scroll to Security, and
      click Open Anyway next to ForenSight. Confirm with your password.
   3. ForenSight asks for an administrator password. Enter it.
   Steps 1-2 happen once per copy. If Open Anyway never appears, the copy
   is damaged or was altered — download it again rather than bypassing it.

   The disk image offers two uses, and says so in its window:
     Local analysis   drag ForenSight to Applications.
     Field triage     copy it onto your USB drive and run it from there.
   A licence binds to the drive ForenSight runs from, so an Applications copy
   and a USB copy each need their own licence.

 Windows
   Before extracting the .zip, right-click it > Properties > tick Unblock >
   OK. Otherwise every file carries the "downloaded from the internet" mark.
   1. Double-click ForenSight.exe. If SmartScreen says "Windows protected
      your PC", click More info > Run anyway.
   2. Accept the administrator (UAC) prompt. ForenSight always asks for it.

 Linux
   Linux has no equivalent of the macOS and Windows warnings. Three things
   decide whether it starts, and all three are about THIS drive and THIS
   session, never the machine's disk:

   1. Permission to run. Extract with tar, which keeps permissions:
          tar -xzf ForenSight-*-linux-x64.tar.gz
      If you see "Permission denied", restore them:
          chmod +x ForenSight cli/ForenSight-cli
      If that is refused, the drive is mounted without execute rights.
      Remount it with them (use your drive's real mount point):
          sudo mount -o remount,exec /media/$USER/YOUR-DRIVE
   2. Administrator rights. From a terminal in linux-x64:
          ./ForenSight
      Your desktop's own password prompt appears (pkexec). On Wayland
      desktops — the default on Ubuntu and Fedora — ForenSight briefly lets
      the administrator account draw on your screen, the same way GParted
      does, and removes that permission when you close it. Nothing is written
      to disk for this. If no prompt appears at all (over SSH, or on a desktop
      with no password agent), use the command-line tool with sudo:
          sudo ./cli/ForenSight-cli scan ...
   3. Starting from the file manager. Some file managers open a program as a
      file instead of running it. If double-clicking does nothing, start it
      from a terminal as in step 2.

   Why a plain folder and not an AppImage, Snap or Flatpak? Those are the
   usual Linux formats, and each is wrong for a triage tool. An AppImage
   needs FUSE 2, missing by default since Ubuntu 22.10, and unpacks itself
   onto the machine's own disk — on a machine you are examining, a write to
   the evidence. Snap and Flatpak must be INSTALLED, and their sandboxes block
   the raw disk access forensic collection depends on. A folder you extract
   onto your drive and run with sudo is also how the established open-source
   triage tools ship: UAC, AVML and Velociraptor are all used this way.

 THERE IS ALSO A COMMAND-LINE VERSION. Everything the window can do, it can
 do too, and it is the right choice for scripted or repeatable work. It is
 not shown next to the app so the folder stays simple. See README-CLI.txt.

-------------------------------------------------------------------------------
 3. RUN IT FROM THIS DRIVE, NOT FROM THE MACHINE
-------------------------------------------------------------------------------

 ForenSight is designed to run FROM removable media, examining the machine it
 is plugged into. Do not copy it onto the computer you are examining:

   * Copying files onto a suspect machine changes that machine.
   * Your licence is tied to THIS physical drive (section 4). Run the tool
     from somewhere else and it will refuse to start.

 Results are written to cases/ on this drive, never to the machine under
 examination.

-------------------------------------------------------------------------------
 4. LICENSING — READ THIS BEFORE YOU SET UP
-------------------------------------------------------------------------------

 Your licence is locked to the physical drive ForenSight runs from. One
 licence = one drive.

 If you already have license.forensight in the folder above, you are ready —
 skip to section 5.

 IF YOU NEED A LICENCE — full walkthrough in README-LICENSE-ACTIVATION.txt.
 The short version, both ways:

   Step 1  Copy the whole ForenSight folder onto the drive you intend to use
           in the field. Do this FIRST.

   Step 2  From that drive, generate a request. Either way works:

           IN THE APP (easiest):
             Start ForenSight, click "Licensing" in the left sidebar, then
             "Generate request…". Save the file it offers.

           ON THE COMMAND LINE:
             macOS    ./osx-arm64/cli/ForenSight-cli license request \
                          --out forensight-request.json
             Windows  .\win-x64\cli\ForenSight-cli.exe license request `
                          --out forensight-request.json
             Linux    ./linux-x64/cli/ForenSight-cli license request \
                          --out forensight-request.json

           (On an Intel Mac use osx-x64 instead of osx-arm64.)

   Step 3  Email forensight-request.json to your vendor.

           It contains no secret: a one-way fingerprint, the drive's model
           name, your OS version and the tool version. Your drive's actual
           serial number is not in it and cannot be recovered from it.

   Step 4  Your vendor emails back license.forensight. Put it in the
           ForenSight folder, beside the OS folders. In the app you can also
           use Licensing → "Import licence…".

   Step 5  Confirm it works. In the app, Licensing shows the status. Or:

             ./osx-arm64/cli/ForenSight-cli license status \
                 --license ./license.forensight

           You want:  Licence status : Valid  (RUNNABLE)

 THE MOST COMMON MISTAKE: running step 2 from your own laptop instead of from
 the field drive. The licence then only works on that laptop. Copy first,
 then request.

 There is no online activation and no "phone home". Once licensed, this drive
 works offline forever, in an evidence room with no network.

-------------------------------------------------------------------------------
 5. THE SIDECAR FOLDER
-------------------------------------------------------------------------------

 sidecar/ holds the reference data ForenSight reads while scanning:

   hashsets/      Known-good (NIST NSRL) and known-bad file hashes
   yara/          YARA scanning engine, per platform
   yara-rules/    The YARA rule set
   ocr/           Text recognition engine + language data
   acquirers/     Memory acquisition helpers
   keywords/      Keyword and regular-expression lists
   oui/           Network hardware manufacturer lookup

 Do not rename or move this folder. ForenSight finds it by looking beside
 itself; if it is missing, the tool still runs but says clearly in the report
 which capability was unavailable. It never pretends to have checked
 something it could not check.

 You may add your own keyword lists and hash sets to the matching folders.

-------------------------------------------------------------------------------
 6. THE OTHER FILES IN EACH OS FOLDER
-------------------------------------------------------------------------------

 Every file beside the application is a library it loads at run time. They
 are not optional and must stay where they are.

   libSkiaSharp / libHarfBuzzSharp     Draw the window and its text
   libAvaloniaNative (macOS)           Connects the window to macOS
   av_libglesv2.dll (Windows)          Graphics acceleration
   e_sqlite3 / libe_sqlite3            The in-memory evidence store

 On macOS you will not see the application's libraries: they sit inside
 ForenSight.app, which is a folder macOS presents as a single icon. Right-click
 it and choose "Show Package Contents" to look.

 They cannot be tidied into a shared folder. The .NET runtime loads a native
 library only from the directory holding the program that needs it; moved one
 level down, the application fails to start. That is why cli/ carries its own
 copy of the database library.

 A NOTE ON ICONS, since it differs per platform and is not a fault:

   Windows   Both ForenSight.exe and the command-line tool carry the logo.
   macOS     ForenSight.app carries it. The command-line tool cannot: a plain
             Unix executable has nowhere on disk to store an icon — only an
             .app bundle does.
   Linux     Neither file can carry one, for the same reason. The RUNNING
             window shows the logo regardless, and install-icons.sh puts it in
             your menu and dock.

-------------------------------------------------------------------------------
 7. RESULTS
-------------------------------------------------------------------------------

 Every scan writes to cases/<your-case-number>/ :

   report.html      Open in any browser. Self-contained, works offline.
   facts.json       Every collected fact, uncapped, for your own tooling.
   footprint.json   What ForenSight itself did and touched, disclosed in full.

 READ footprint.json. It is where the tool tells you what it could NOT do —
 a missing sidecar file, a permission it did not have, a capability that was
 skipped. An empty result and a blocked result look identical otherwise, and
 that difference matters in court.

-------------------------------------------------------------------------------
 8. WHAT FORENSIGHT WILL NOT DO
-------------------------------------------------------------------------------

   * It never writes to the machine being examined.
   * It never changes file timestamps on that machine.
   * It never opens a network connection during a scan.
   * It never runs a module without a valid licence — it stops instead.

 Where perfect invisibility is not achievable — running any program on a live
 machine leaves some trace — that is written into footprint.json rather than
 hidden.

-------------------------------------------------------------------------------
 9. SUPPORT
-------------------------------------------------------------------------------

 Quote your case number, the contents of footprint.json, and the tool version
 (shown in every report header).
