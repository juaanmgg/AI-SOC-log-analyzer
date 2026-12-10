#!/usr/bin/env bash
# HawkSift E2E test in an Ubuntu 24.04 VM with Multipass.
#
# Usage: scripts/e2e_vm.sh [--destroy]
#
#   --destroy   deletes the VM when done (by default it is kept for inspection
#               with `multipass shell aisoc-e2e`).
#
# It is idempotent: it reuses the VM if it already exists, reinstalls the package from
# the mounted repo and cleans up test rules from earlier runs. It exits with a non-zero
# code if any case fails. Optional variable: VM_NAME (default aisoc-e2e).
set -euo pipefail

VM_NAME="${VM_NAME:-aisoc-e2e}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MOUNT_DIR="/home/ubuntu/aisoc-repo"
STAGE_DIR="/tmp/aisoc-stage"
SRC_DIR="/opt/aisoc-src"
VENV_DIR="/opt/aisoc-venv"
DESTROY=0

for arg in "$@"; do
  case "$arg" in
    --destroy) DESTROY=1 ;;
    -h | --help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

log() { printf '\n==> %s\n' "$*"; }
# Remote commands go through stdin: multipass exec joins the arguments back into a single
# string for sh, which breaks multi-line scripts. `set -u` goes inside because bash loads
# /etc/bash.bashrc over SSH and PS1 is not defined there.
vm_user() { { echo 'set -euo pipefail'; cat; } | multipass exec "$VM_NAME" -- bash -s; }
vm_root() { { echo 'set -euo pipefail'; cat; } | multipass exec "$VM_NAME" -- sudo bash -s; }
wait_for_vm() {
  # After launching the VM or enabling the mounts, SSH may take a few seconds to answer.
  for _ in $(seq 1 30); do
    multipass exec "$VM_NAME" -- true >/dev/null 2>&1 && return 0
    sleep 2
  done
  echo "The VM $VM_NAME does not answer over SSH" >&2
  return 1
}

command -v multipass >/dev/null || {
  echo "multipass is not installed" >&2
  exit 2
}

# 1. VM: reused if it already exists.
if multipass info "$VM_NAME" >/dev/null 2>&1; then
  state="$(multipass info "$VM_NAME" --format csv | awk -F, 'NR==2 {print $2}')"
  log "Reusing the VM $VM_NAME (state: $state)"
  [ "$state" = "Running" ] || multipass start "$VM_NAME"
else
  log "Launching the VM $VM_NAME (Ubuntu 24.04)"
  multipass launch 24.04 --name "$VM_NAME" --cpus 2 --memory 2G --disk 8G
fi

if ! multipass info "$VM_NAME" | grep -q "=> $MOUNT_DIR"; then
  log "Mounting $REPO_DIR at $VM_NAME:$MOUNT_DIR"
  multipass mount "$REPO_DIR" "$VM_NAME:$MOUNT_DIR"
fi

wait_for_vm

# 2. Installation: copy only what is needed (as ubuntu, owner of the mount) so no build/
#    or egg-info ends up in the host's repo, and install it in a venv.
log "Installing the package in $VENV_DIR"
vm_user <<EOF
rm -rf $STAGE_DIR && mkdir -p $STAGE_DIR
cp -r $MOUNT_DIR/pyproject.toml $MOUNT_DIR/src $MOUNT_DIR/scripts $STAGE_DIR/
find $STAGE_DIR \( -name '*.egg-info' -o -name '__pycache__' \) -prune -exec rm -rf {} +
EOF
vm_root <<EOF
if ! dpkg -s python3-venv ufw >/dev/null 2>&1; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv ufw
fi
rm -rf $SRC_DIR && cp -r $STAGE_DIR $SRC_DIR
[ -x $VENV_DIR/bin/python ] || python3 -m venv $VENV_DIR
$VENV_DIR/bin/pip install -q --disable-pip-version-check $SRC_DIR
EOF

# 3. UFW: allow SSH BEFORE enabling it; multipass uses SSH to talk to the VM.
log "Configuring UFW (allow OpenSSH before enable)"
vm_root <<'EOF'
ufw allow OpenSSH >/dev/null
if ! ufw status | grep -q 'Status: active'; then ufw --force enable; fi
ufw status verbose | head -5
EOF

# 4. Test cases (inside the VM, as root).
log "Running the E2E cases"
set +e
multipass exec "$VM_NAME" -- sudo "$VENV_DIR/bin/python" "$SRC_DIR/scripts/e2e_guest.py"
status=$?
set -e

if [ "$DESTROY" -eq 1 ]; then
  log "Deleting the VM $VM_NAME"
  multipass delete --purge "$VM_NAME"
else
  log "The VM $VM_NAME is kept: multipass shell $VM_NAME"
fi

exit "$status"
