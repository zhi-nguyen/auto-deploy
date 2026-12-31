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

    @abstractmethod
    def install_docker_commands(self, target_user: str) -> list[str]:
        """Return ordered shell commands to install Docker Engine + Compose plugin."""

    @abstractmethod
    def install_nginx_command(self) -> str:
        """Return shell command to install Nginx."""

    @abstractmethod
    def install_certbot_command(self) -> str:
        """Return shell command to install Certbot Nginx plugin."""

    @abstractmethod
    def install_git_command(self) -> str:
        """Return shell command to install Git."""
