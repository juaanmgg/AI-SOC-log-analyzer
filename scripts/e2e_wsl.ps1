<#
.SYNOPSIS
HawkSift E2E test against a real UFW in a disposable WSL2 distro (Windows).

.DESCRIPTION
Windows equivalent of scripts/e2e_vm.sh: instead of a Multipass VM it uses a dedicated
WSL2 distro (by default "hawksift-e2e", Ubuntu 24.04), separate from your other distros,
because the cases modify the real UFW. It is idempotent: it reuses the distro if it
exists, reinstalls the package from the repo and runs scripts/e2e_guest.py as root. It
exits with a non-zero code if any case fails.

.PARAMETER Destroy
Deletes the distro when done (wsl --unregister). By default it is kept for inspection
with: wsl -d hawksift-e2e

.PARAMETER Distro
Name of the disposable distro (default hawksift-e2e).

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

# Scripts go through stdin without \r: bash does not accept CRLF line endings. PowerShell
# appends a CRLF to what it sends, so the last line is a comment.
function Invoke-GuestRoot([string]$script) {
    $body = "set -euo pipefail`n" + ($script -replace "`r", "") + "`n#"
    $body | wsl.exe -d $Distro -u root -- bash -s
    if ($LASTEXITCODE -ne 0) { throw "A step failed inside $Distro (exit code $LASTEXITCODE)" }
}

function Test-DistroExists {
    # wsl.exe writes UTF-16: strip the nulls before comparing.
    $names = (wsl.exe -l -q) | ForEach-Object { ($_ -replace "`0", "").Trim() }
    return $names -contains $Distro
}

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Write-Error "WSL is not installed"
    exit 2
}

# 1. Distro: reused if it already exists.
if (Test-DistroExists) {
    Write-Step "Reusing the distro $Distro"
} else {
    Write-Step "Installing the distro $Distro (Ubuntu 24.04)"
    wsl.exe --install Ubuntu-24.04 --name $Distro --no-launch
    if ($LASTEXITCODE -ne 0 -or -not (Test-DistroExists)) { throw "Could not install $Distro" }
}

# 2. Installation: copy only what is needed from /mnt/c so no build/ or egg-info ends up
#    in the Windows repo, and install it in a venv.
$repoInGuest = (wsl.exe -d $Distro -u root -- wslpath -a ($repo -replace "\\", "/")).Trim()
Write-Step "Installing the package in $venvDir"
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

# 3. UFW: e2e_guest.py checks that OpenSSH is allowed, as in the VM.
Write-Step "Configuring UFW (allow OpenSSH before enable)"
Invoke-GuestRoot @'
ufw allow OpenSSH >/dev/null
if ! ufw status | grep -q 'Status: active'; then ufw --force enable; fi
ufw status verbose | head -5
'@

# 4. Test cases (inside the distro, as root).
Write-Step "Running the E2E cases"
wsl.exe -d $Distro -u root -- "$venvDir/bin/python" "$srcDir/scripts/e2e_guest.py"
$status = $LASTEXITCODE

if ($Destroy) {
    Write-Step "Deleting the distro $Distro"
    wsl.exe --unregister $Distro
} else {
    Write-Step "The distro $Distro is kept: wsl -d $Distro"
}

exit $status
