#!/usr/bin/env bash
#
# Launch the ForenSight desktop GUI with root privileges, on macOS or Linux.
#
# WHY THIS EXISTS. ForenSight is an elevated-only tool, but nothing on macOS stops it starting
# unprivileged — the licence gate reads the storage-controller serial without root there — and an
# unprivileged scan completes, reports no error, and returns names-only rows for every root-gated
# artefact. A saved Wi-Fi table with 63 SSIDs and no connection history for any of them reads as a
# machine that never connected to anything. Root is what makes /Library/Preferences/
# com.apple.wifi.known-networks.plist (0600 root:wheel) readable, and /private/var/db/SystemKey with
# it, plus other users' homes, raw volume reads and deleted-file recovery.
#
# TWO THINGS THIS SCRIPT IS CAREFUL ABOUT, both of which bite when you do it by hand:
#
#   1. It builds as YOU and only launches as root. `sudo dotnet run` runs the whole SDK as root,
#      which leaves root-owned obj/ and bin/ trees and a root NuGet cache in your checkout — your
#      next ordinary build then fails on permissions.
#   2. It preserves HOME, and sudo exports SUDO_USER alongside it. Both matter, and NEITHER is
#      sufficient on its own: .NET resolves SpecialFolder.Desktop through the EFFECTIVE user's passwd
#      entry on macOS, not through HOME, so a run launched with HOME already set correctly still wrote
#      a completed one-hour Lab scan to /var/root/Desktop/ForenSight-Reports — a directory the
#      operator's own account cannot even list. The real fix is in the application
#      (src/ForenSight.Gui/Models/OperatorPaths.cs), which resolves the INVOKING operator's home from
#      SUDO_USER and HOME together. This is the launcher half of it. `env HOME=…` rather than an inline
#      `sudo HOME=…` assignment, because sudoers' env_reset can refuse those outright.
#
# FULL DISK ACCESS IS A SEPARATE GRANT, and root does NOT bypass it on macOS. Safari history,
# Messages, Mail, TCC.db and quarantine stay unreadable until the responsible process holds it.
# Grant it to your terminal (System Settings -> Privacy & Security -> Full Disk Access -> add
# Terminal or iTerm), quit and reopen the terminal, then run this from there.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: tools/run-gui-elevated.sh [-c Debug|Release] [--no-build] [-- <gui args>]

  -c, --configuration   Build configuration to build and launch (default: Debug)
      --no-build        Launch the existing build output; do not build first
  -h, --help            Show this message

Run it as yourself, NOT under sudo — it builds as you and elevates only the launch.
USAGE
}

CONFIGURATION=Debug
BUILD=1
GUI_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -c|--configuration) CONFIGURATION="${2:?-c needs a configuration}"; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; GUI_ARGS+=("$@"); break ;;
    *) GUI_ARGS+=("$1"); shift ;;
  esac
done

# Being root HERE means the build would run as root too, which is the whole thing this avoids.
if [[ "${EUID}" -eq 0 ]]; then
  echo "run-gui-elevated.sh: run this as yourself, not under sudo — it elevates the launch on its own." >&2
  echo "  (running it as root would build as root and leave root-owned obj/ and bin/ in your checkout)" >&2
  exit 1
fi

case "$(uname -s)" in
  Darwin|Linux) ;;
  *) echo "run-gui-elevated.sh: macOS and Linux only. On Windows, launch ForenSight.Gui.exe with 'Run as administrator'." >&2; exit 1 ;;
esac

command -v sudo >/dev/null || { echo "run-gui-elevated.sh: sudo not found." >&2; exit 1; }

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GUI_BINARY="${REPO_ROOT}/src/ForenSight.Gui/bin/${CONFIGURATION}/net8.0/ForenSight.Gui"

# The GUI project, not the solution: ProjectReference pulls in Core and Modules, and the test project
# is not needed to launch.
GUI_PROJECT="${REPO_ROOT}/src/ForenSight.Gui/ForenSight.Gui.csproj"
BUILD_LOG="$(mktemp -t forensight-gui-build)"
trap 'rm -f "${BUILD_LOG}"' EXIT

# Runs one build, with a heartbeat. Output is kept and shown ONLY on failure — this is a launcher, and
# `dotnet build` installs its own terminal logger over MSBuild's quiet/ErrorsOnly switches, so there is
# no flag that prints errors and nothing else. But silence plus a long build is indistinguishable from
# a hung script, which is exactly how this read the first time a restore blocked: "Building…" and then
# nothing, no password prompt, no window. Hence the ticking seconds.
run_build() {
  dotnet build "${GUI_PROJECT}" -c "${CONFIGURATION}" --nologo "$@" >"${BUILD_LOG}" 2>&1 &
  local build_pid=$! elapsed=0
  while kill -0 "${build_pid}" 2>/dev/null; do
    sleep 5
    elapsed=$((elapsed + 5))
    if [[ ${elapsed} -ge 20 ]]; then
      printf '  still building (%ds)… ^C is safe, nothing has been read from the target yet\n' "${elapsed}"
    fi
  done
  wait "${build_pid}"
}

if [[ "${BUILD}" -eq 1 ]]; then
  echo "Building ${CONFIGURATION} as $(id -un)…"
  # --no-restore FIRST, always. A restore is only needed when a project file or package reference
  # changed, and it is the part that blocks: measured on this machine, an ordinary restore sat for
  # over seven minutes with nuget.org answering in one second, while the same build with --no-restore
  # finished in thirteen. Falling back rather than assuming keeps a fresh checkout working.
  if ! run_build --no-restore; then
    echo "  retrying with a package restore (needs the network, and is the slow part)…"
    if ! run_build; then
      cat "${BUILD_LOG}" >&2
      echo "run-gui-elevated.sh: build failed; not launching." >&2
      exit 1
    fi
  fi
fi

if [[ ! -x "${GUI_BINARY}" ]]; then
  echo "run-gui-elevated.sh: no GUI binary at ${GUI_BINARY}" >&2
  [[ "${BUILD}" -eq 0 ]] && echo "  (--no-build was passed; build it first, or drop the flag)" >&2
  exit 1
fi

# The licence gate looks for this beside the binary and refuses to scan without it. Say so now rather
# than after the splash screen.
if [[ ! -f "$(dirname "${GUI_BINARY}")/license.forensight" ]]; then
  echo "note: no license.forensight beside the binary — the scan gate will refuse to run." >&2
  echo "      Put one in dev-license/ and rebuild; it is copied to the output automatically." >&2
fi

# Whether a prompt is coming, said BEFORE it does or does not appear. sudo caches a successful
# authentication per terminal for a few minutes, so a launch that follows an earlier sudo in the same
# window goes straight through — which looks exactly like the script failing to elevate at all.
if sudo -n true 2>/dev/null; then
  echo "Launching elevated. sudo already has your credentials cached, so it will NOT prompt."
else
  echo "Launching elevated. sudo will ask for your password."
fi
echo "Confirm it worked on the Modules screen: it states which of the two it is, in so many words."
# Split, because macOS ships bash 3.2, where `"${GUI_ARGS[@]}"` on an EMPTY array trips `set -u`.
if [[ ${#GUI_ARGS[@]} -gt 0 ]]; then
  exec sudo env HOME="${HOME}" "${GUI_BINARY}" "${GUI_ARGS[@]}"
else
  exec sudo env HOME="${HOME}" "${GUI_BINARY}"
fi
