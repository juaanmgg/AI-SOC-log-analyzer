"""Adaptador seguro para UFW en Linux."""

import ipaddress
import logging
import subprocess

from hawksift.adapters.firewall.base import FirewallAdapter

LOGGER = logging.getLogger(__name__)


class UfwAdapter(FirewallAdapter):
    """Ejecuta reglas UFW sin pasar por una shell."""

    @staticmethod
    def _run(command: list[str]) -> bool:
        try:
            subprocess.run(
                command,
                check=True,
                shell=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError):
            LOGGER.exception("No se pudo ejecutar el comando UFW")
            return False
        return True

    @staticmethod
    def _valid_ip(ip: str) -> bool:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return False
        return True

    def block_ip(self, ip: str) -> bool:
        if not self._valid_ip(ip):
            return False
        # ``prepend`` coloca la regla antes que cualquier ``allow`` existente (p. ej.
        # ``allow 22/tcp``), que de otro modo la anularía. Funciona en IPv4 e IPv6,
        # a diferencia de ``insert 1``, que falla con IPv6 si hay reglas IPv4 delante.
        return self._run(["ufw", "prepend", "deny", "from", ip, "to", "any"])

    def unblock_ip(self, ip: str) -> bool:
        if not self._valid_ip(ip):
            return False
        # ``ufw delete`` localiza la regla por su especificación, no por su posición,
        # así que elimina la misma regla creada con ``prepend``.
        return self._run(["ufw", "delete", "deny", "from", ip, "to", "any"])
