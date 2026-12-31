"""Abstract OS adapter interface so additional Linux distros can be added later."""

from __future__ import annotations

from abc import ABC, abstractmethod


class OsAdapter(ABC):
    """Defines distro-specific commands for package management, firewall, and services."""

    family: str

    @abstractmethod
    def parse_os_family(self, os_id: str, id_like: str) -> bool:
        """Return True if this adapter supports the given /etc/os-release identifiers."""

    @abstractmethod
    def inspect_firewall_command(self) -> str:
        """Return shell command to inspect firewall state."""

    @abstractmethod
    def healthcheck_curl_command(self, port: int, path: str) -> str:
        """Return shell command checking local loopback HTTP readiness."""
