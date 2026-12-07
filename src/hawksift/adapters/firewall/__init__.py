"""Adaptadores de firewall soportados."""

from hawksift.adapters.firewall.base import FirewallAdapter
from hawksift.adapters.firewall.netsh import NetshAdapter
from hawksift.adapters.firewall.ufw import UfwAdapter

__all__ = ["FirewallAdapter", "NetshAdapter", "UfwAdapter"]
