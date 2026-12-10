"""Safe adapter for UFW on Linux."""

import ipaddress
import logging
import subprocess

from hawksift.adapters.firewall.base import FirewallAdapter

LOGGER = logging.getLogger(__name__)


class UfwAdapter(FirewallAdapter):
    """Runs UFW rules without going through a shell."""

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
            LOGGER.exception("Could not run the UFW command")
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
        # ``prepend`` puts the rule ahead of any existing ``allow`` (e.g.
        # ``allow 22/tcp``), which would otherwise override it. It works with IPv4 and
        # IPv6, unlike ``insert 1``, which fails with IPv6 if IPv4 rules come first.
        return self._run(["ufw", "prepend", "deny", "from", ip, "to", "any"])

    def unblock_ip(self, ip: str) -> bool:
        if not self._valid_ip(ip):
            return False
        # ``ufw delete`` finds the rule by its specification, not its position, so it
        # removes the same rule created with ``prepend``.
        return self._run(["ufw", "delete", "deny", "from", ip, "to", "any"])
