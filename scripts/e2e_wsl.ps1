<#
.SYNOPSIS
Prueba E2E de HawkSift contra un UFW real en una distro WSL2 desechable (Windows).

.DESCRIPTION
Equivalente en Windows de scripts/e2e_vm.sh: en lugar de una VM Multipass usa una distro
WSL2 propia (por defecto "hawksift-e2e", Ubuntu 24.04), separada de tus otras distros,
porque los casos modifican el UFW real. Es idempotente: reutiliza la distro si existe,
reinstala el paquete desde el repo y ejecuta scripts/e2e_guest.py como root. Sale con
código distinto de 0 si falla algún caso.

.PARAMETER Destroy
Borra la distro al terminar (wsl --unregister). Por defecto se conserva para
inspeccionarla con: wsl -d hawksift-e2e

.PARAMETER Distro
Nombre de la distro desechable (por defecto hawksift-e2e).

.EXAMPLE
pwsh scripts/e2e_wsl.ps1
#>
param(
    [switch]$Destroy,
    [string]$Distro = "hawksift-e2e"
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$srcDir = "/opt/hawksift-src"
$venvDir = "/opt/hawksift-venv"

function Write-Step([string]$message) { Write-Host "`n==> $message" }

# Los scripts se pasan por stdin sin \r: bash no acepta finales de línea CRLF. PowerShell
# añade un CRLF al final de lo que envía, así que la última línea es un comentario.
function Invoke-GuestRoot([string]$script) {
    $body = "set -euo pipefail`n" + ($script -replace "`r", "") + "`n#"
    $body | wsl.exe -d $Distro -u root -- bash -s
    if ($LASTEXITCODE -ne 0) { throw "Falló un paso dentro de $Distro (código $LASTEXITCODE)" }
}

function Test-DistroExists {
    # wsl.exe escribe en UTF-16: se quitan los nulos antes de comparar.
    $names = (wsl.exe -l -q) | ForEach-Object { ($_ -replace "`0", "").Trim() }
    return $names -contains $Distro
}

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Write-Error "WSL no está instalado"
    exit 2
}

# 1. Distro: se reutiliza si ya existe.
if (Test-DistroExists) {
    Write-Step "Reutilizando la distro $Distro"
} else {
    Write-Step "Instalando la distro $Distro (Ubuntu 24.04)"
    wsl.exe --install Ubuntu-24.04 --name $Distro --no-launch
    if ($LASTEXITCODE -ne 0 -or -not (Test-DistroExists)) { throw "No se pudo instalar $Distro" }
}

# 2. Instalación: se copia solo lo necesario desde /mnt/c para no generar build/ ni
#    egg-info dentro del repo de Windows, y se instala en un venv.
$repoInGuest = (wsl.exe -d $Distro -u root -- wslpath -a ($repo -replace "\\", "/")).Trim()
Write-Step "Instalando el paquete en $venvDir"
Invoke-GuestRoot @"
if ! dpkg -s python3-venv ufw openssh-server >/dev/null 2>&1; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv ufw openssh-server
fi
rm -rf $srcDir && mkdir -p $srcDir
cp -r '$repoInGuest/pyproject.toml' '$repoInGuest/README.md' '$repoInGuest/src' '$repoInGuest/scripts' $srcDir/
find $srcDir \( -name '*.egg-info' -o -name '__pycache__' \) -prune -exec rm -rf {} +
[ -x $venvDir/bin/python ] || python3 -m venv $venvDir
$venvDir/bin/pip install -q --disable-pip-version-check $srcDir
"@

# 3. UFW: e2e_guest.py comprueba que OpenSSH está permitido, como en la VM.
Write-Step "Configurando UFW (allow OpenSSH antes de enable)"
Invoke-GuestRoot @'
ufw allow OpenSSH >/dev/null
if ! ufw status | grep -q 'Status: active'; then ufw --force enable; fi
ufw status verbose | head -5
'@

# 4. Casos de prueba (dentro de la distro, como root).
Write-Step "Ejecutando los casos E2E"
wsl.exe -d $Distro -u root -- "$venvDir/bin/python" "$srcDir/scripts/e2e_guest.py"
$status = $LASTEXITCODE

if ($Destroy) {
    Write-Step "Borrando la distro $Distro"
    wsl.exe --unregister $Distro
} else {
    Write-Step "La distro $Distro se conserva: wsl -d $Distro"
}

exit $status
