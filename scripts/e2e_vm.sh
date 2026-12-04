#!/usr/bin/env bash
# Prueba E2E de AI SOC Log Analyzer en una VM Ubuntu 24.04 con Multipass.
#
# Uso: scripts/e2e_vm.sh [--destroy]
#
#   --destroy   borra la VM al terminar (por defecto se conserva para inspeccionarla
#               con `multipass shell aisoc-e2e`).
#
# Es idempotente: reutiliza la VM si ya existe, reinstala el paquete desde el repo
# montado y limpia las reglas de prueba de ejecuciones anteriores. Sale con código
# distinto de 0 si falla algún caso. Variable opcional: VM_NAME (por defecto aisoc-e2e).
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
      echo "Opción desconocida: $arg" >&2
      exit 2
      ;;
  esac
done

log() { printf '\n==> %s\n' "$*"; }
# Los comandos remotos se pasan por stdin: multipass exec vuelve a unir los argumentos
# en una cadena para sh, lo que rompe los scripts multilínea. `set -u` va dentro porque
# bash carga /etc/bash.bashrc por SSH y ahí PS1 no está definida.
vm_user() { { echo 'set -euo pipefail'; cat; } | multipass exec "$VM_NAME" -- bash -s; }
vm_root() { { echo 'set -euo pipefail'; cat; } | multipass exec "$VM_NAME" -- sudo bash -s; }
wait_for_vm() {
  # Tras lanzar la VM o activar los montajes, SSH puede tardar unos segundos en responder.
  for _ in $(seq 1 30); do
    multipass exec "$VM_NAME" -- true >/dev/null 2>&1 && return 0
    sleep 2
  done
  echo "La VM $VM_NAME no responde por SSH" >&2
  return 1
}

command -v multipass >/dev/null || {
  echo "multipass no está instalado" >&2
  exit 2
}

# 1. VM: se reutiliza si ya existe.
if multipass info "$VM_NAME" >/dev/null 2>&1; then
  state="$(multipass info "$VM_NAME" --format csv | awk -F, 'NR==2 {print $2}')"
  log "Reutilizando la VM $VM_NAME (estado: $state)"
  [ "$state" = "Running" ] || multipass start "$VM_NAME"
else
  log "Lanzando la VM $VM_NAME (Ubuntu 24.04)"
  multipass launch 24.04 --name "$VM_NAME" --cpus 2 --memory 2G --disk 8G
fi

if ! multipass info "$VM_NAME" | grep -q "=> $MOUNT_DIR"; then
  log "Montando $REPO_DIR en $VM_NAME:$MOUNT_DIR"
  multipass mount "$REPO_DIR" "$VM_NAME:$MOUNT_DIR"
fi

wait_for_vm

# 2. Instalación: se copia solo lo necesario (como ubuntu, dueño del montaje) para no
#    generar build/ ni egg-info dentro del repo del host, y se instala en un venv.
log "Instalando el paquete en $VENV_DIR"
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

# 3. UFW: se permite SSH ANTES de activarlo; multipass usa SSH para hablar con la VM.
log "Configurando UFW (allow OpenSSH antes de enable)"
vm_root <<'EOF'
ufw allow OpenSSH >/dev/null
if ! ufw status | grep -q 'Status: active'; then ufw --force enable; fi
ufw status verbose | head -5
EOF

# 4. Casos de prueba (dentro de la VM, como root).
log "Ejecutando los casos E2E"
set +e
multipass exec "$VM_NAME" -- sudo "$VENV_DIR/bin/python" "$SRC_DIR/scripts/e2e_guest.py"
status=$?
set -e

if [ "$DESTROY" -eq 1 ]; then
  log "Borrando la VM $VM_NAME"
  multipass delete --purge "$VM_NAME"
else
  log "La VM $VM_NAME se conserva: multipass shell $VM_NAME"
fi

exit "$status"
