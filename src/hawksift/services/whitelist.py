"""Whitelist of IPs and CIDR ranges protected from blocking."""

import ipaddress
import logging
from collections.abc import Iterable
from pathlib import Path

LOGGER = logging.getLogger(__name__)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_ENTRIES: tuple[str, ...] = ("127.0.0.0/8", "::1")


def normalize_ip(value: object) -> IPAddress | None:
    """Returns the canonical IP (IPv4 for ``::ffff:a.b.c.d``) or ``None`` if invalid."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


class Whitelist:
    """Set of exempt networks; accepts single IPs and CIDR ranges."""

    def __init__(self, entries: Iterable[str] = (), *, include_defaults: bool = True) -> None:
        self._networks: list[IPNetwork] = []
        if include_defaults:
            for entry in DEFAULT_ENTRIES:
                self.add(entry)
        for entry in entries:
            if not self.add(entry):
                LOGGER.warning("Invalid whitelist entry ignored: %r", entry, extra={"entry": entry})

    def add(self, entry: str) -> bool:
        """Adds an IP or network; returns ``False`` if the entry is invalid."""
        try:
            network = ipaddress.ip_network(entry.strip(), strict=False)
        except ValueError:
            return False
        self._networks.append(network)
        return True

    def __contains__(self, value: object) -> bool:
        address = normalize_ip(value)
        if address is None:
            return False
        return any(
            address.version == network.version and address in network for network in self._networks
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "Whitelist":
        """Loads one entry per line; ignores empty lines and ``#`` comments."""
        file_path = Path(path)
        entries: list[str] = []
        if file_path.exists():
            with file_path.open(encoding="utf-8") as file:
                for raw_line in file:
                    entry = raw_line.split("#", 1)[0].strip()
                    if entry:
                        entries.append(entry)
        return cls(entries)
