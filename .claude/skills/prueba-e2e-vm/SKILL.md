---
name: prueba-e2e-vm
description: Ejecutar la prueba E2E real (UFW, CLI y paquete instalado) en una distro WSL2 desechable del PC Windows de Juan (scripts/e2e_wsl.ps1) o en la VM Multipass del Mac (scripts/e2e_vm.sh), e interpretar el resultado.
---

# Prueba E2E con UFW real

Comprueba el paquete instalado contra un UFW real en Ubuntu 24.04. Úsala antes de un PR
que toque firewall, CLI, Dockerfile o empaquetado, y antes de cada versión. Los dos
scripts ejecutan los mismos casos (`scripts/e2e_guest.py`).

## Dónde se ejecuta

- **PC Windows de Juan (el equipo principal desde 2026-12-08):** `scripts/e2e_wsl.ps1`,
  en la distro WSL2 propia `hawksift-e2e`. Nunca en la distro `Ubuntu` de Juan: los casos
  cambian el firewall.
- **Mac de Juan:** `scripts/e2e_vm.sh`, en la VM Multipass `aisoc-e2e`.
- Desde una sesión en la nube: **no** se puede. Pide a Juan permiso para lanzarla en su
  equipo con Remote Control, en la carpeta del repo, con la rama del PR ya descargada
  (`git fetch origin <rama> && git switch <rama>`).

## Comando

```powershell
pwsh scripts/e2e_wsl.ps1            # Windows: conserva la distro
pwsh scripts/e2e_wsl.ps1 -Destroy   # Windows: la borra al terminar
```

```bash
scripts/e2e_vm.sh            # Mac: conserva la VM para inspeccionarla
scripts/e2e_vm.sh --destroy  # Mac: la borra al terminar
```

Son idempotentes: reutilizan la distro o la VM, reinstalan el paquete desde el repo y
limpian las reglas de prueba anteriores. Código de salida distinto de 0 = algún caso falló.
La primera ejecución en Windows descarga Ubuntu 24.04 y paquetes (unos minutos).

## Si falla

1. Lee qué caso falló en la salida (`==> Ejecutando los casos E2E`).
2. Inspecciona: en Windows `wsl -d hawksift-e2e -u root`, en el Mac `multipass shell
   aisoc-e2e`; luego `ufw status numbered` (con sudo en el Mac) y los logs del analizador.
3. En el Mac, si la VM no responde por SSH, `multipass restart aisoc-e2e` y repite.
4. Un fallo real se arregla con un test unitario que lo reproduzca primero, como cualquier
   bug (ver `CLAUDE.md`).

## Qué va al PR

Solo «E2E: OK (N casos)» o el caso que falló y por qué. Nunca IPs ni logs del equipo de
Juan.
