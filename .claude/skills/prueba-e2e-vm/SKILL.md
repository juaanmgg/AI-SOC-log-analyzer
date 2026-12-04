---
name: prueba-e2e-vm
description: Ejecutar la prueba E2E real (UFW, CLI y paquete instalado) en la VM Multipass del Mac de Juan con scripts/e2e_vm.sh, e interpretar el resultado.
---

# Prueba E2E en VM

Comprueba el paquete instalado contra un UFW real en una VM Ubuntu 24.04 (`aisoc-e2e`).
Solo funciona en el Mac de Juan, que tiene Multipass. Úsala antes de un PR que toque
firewall, CLI, Dockerfile o empaquetado, y antes de cada versión.

## Dónde se ejecuta

- Desde una sesión en la nube: **no** se puede. Pide a Juan permiso para lanzarla en su
  Mac con Remote Control, en la carpeta del repo, con la rama del PR ya descargada
  (`git fetch origin <rama> && git switch <rama>`).
- En el Mac: desde la raíz del repo.

## Comando

```bash
scripts/e2e_vm.sh            # conserva la VM para inspeccionarla
scripts/e2e_vm.sh --destroy  # la borra al terminar
```

Es idempotente: reutiliza la VM, reinstala el paquete desde el repo montado y limpia las
reglas de prueba anteriores. Código de salida distinto de 0 = algún caso falló.

## Si falla

1. Lee qué caso falló en la salida (`==> Ejecutando los casos E2E`).
2. Inspecciona dentro de la VM: `multipass shell aisoc-e2e`, luego `sudo ufw status
   numbered` y los logs del analizador.
3. Si la VM no responde por SSH, `multipass restart aisoc-e2e` y repite.
4. Un fallo real se arregla con un test unitario que lo reproduzca primero, como cualquier
   bug (ver `CLAUDE.md`).

## Qué va al PR

Solo «E2E en VM: OK (N casos)» o el caso que falló y por qué. Nunca IPs ni logs del
equipo de Juan.
