#!/usr/bin/env bash
# Seeds Docker and podman container artifacts on the Linux VM for Gateway #21 verification.
# Covers four storage roots (docker rootful, podman rootful, podman rootless x2 homes) and the four
# lifecycle states the gateway's §8 plan requires: running-with-dropped-file, stopped, removed, and
# a container that deleted an image file (the overlayfs whiteout case).
set -uo pipefail

IMG=busybox:latest
say() { echo; echo "=== $* ==="; }

seed_one() {           # $1 = label, $2 = command prefix (e.g. "sudo docker")
  local label="$1"; shift
  local rt=("$@")
  say "$label — pulling $IMG"
  "${rt[@]}" pull "$IMG" >/dev/null 2>&1 || { echo "PULL FAILED for $label"; return 1; }

  # 1. running, with a file dropped into the writable upper layer
  "${rt[@]}" rm -f fs-running >/dev/null 2>&1
  "${rt[@]}" run -d --name fs-running "$IMG" sh -c \
    'echo FORENSIGHT-DROPPED-PAYLOAD > /tmp/evil.sh; while true; do echo heartbeat; sleep 5; done' >/dev/null

  # 2. stopped, with a non-zero exit code so FinishedAt/ExitCode are both meaningful
  "${rt[@]}" rm -f fs-stopped >/dev/null 2>&1
  "${rt[@]}" run --name fs-stopped "$IMG" sh -c 'echo stopping; exit 42' >/dev/null 2>&1

  # 3. whiteout: delete a file that came from the image, leaving a deletion record in the upper layer
  "${rt[@]}" rm -f fs-whiteout >/dev/null 2>&1
  "${rt[@]}" run --name fs-whiteout "$IMG" sh -c 'rm -f /bin/vi; rm -rf /var/spool' >/dev/null 2>&1

  # 4. removed — created then deleted, so only orphaned on-disk remnants can survive
  "${rt[@]}" run --name fs-removed "$IMG" sh -c 'echo gone-soon' >/dev/null 2>&1
  "${rt[@]}" rm -f fs-removed >/dev/null 2>&1

  # 5. a named volume and a bind mount, plus a log big enough to prove the tail-not-head cap
  "${rt[@]}" volume create fs-vol >/dev/null 2>&1
  mkdir -p "/tmp/fs-bind-$(id -un)" && echo bind-data > "/tmp/fs-bind-$(id -un)/note.txt"
  "${rt[@]}" rm -f fs-mounts >/dev/null 2>&1
  "${rt[@]}" run --name fs-mounts -v fs-vol:/data -v "/tmp/fs-bind-$(id -un)":/bind "$IMG" \
    sh -c 'echo vol > /data/f.txt; cat /bind/note.txt' >/dev/null 2>&1

  "${rt[@]}" rm -f fs-bigLog >/dev/null 2>&1
  "${rt[@]}" run --name fs-bigLog "$IMG" sh -c \
    'i=0; while [ $i -lt 20000 ]; do echo "LOGLINE-$i padding-padding-padding-padding"; i=$((i+1)); done; echo FORENSIGHT-LOG-TAIL-MARKER' >/dev/null 2>&1

  say "$label — result"
  "${rt[@]}" ps -a --format '{{.Names}}\t{{.Status}}' 2>/dev/null
}

# Re-invoked as another user for the rootless case, rather than inlining the function with
# `declare -f` — that mangles $1/$@ through the sudo -c string.
if [ "${1:-}" = "--rootless-only" ]; then
  seed_one "podman rootless ($(id -un))" podman
  exit 0
fi

seed_one "docker rootful"  sudo docker
seed_one "podman rootful"  sudo podman
seed_one "podman rootless (priyanshu)" podman

say "podman rootless (evidence2)"
sudo loginctl enable-linger evidence2 >/dev/null 2>&1
sudo cp "$0" /tmp/seed-containers-evidence2.sh
sudo chmod 755 /tmp/seed-containers-evidence2.sh
sudo -iu evidence2 bash /tmp/seed-containers-evidence2.sh --rootless-only
sudo rm -f /tmp/seed-containers-evidence2.sh

say "storage roots on disk"
sudo ls -d /var/lib/docker /var/lib/containers /home/*/.local/share/containers 2>/dev/null
