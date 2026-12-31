"""OS adapter for Ubuntu and Debian (apt, ufw, systemctl)."""

from __future__ import annotations

from app.core.constants import OS_FAMILY_DEBIAN
from app.core.security import quote_arg
from app.infra.os_adapters.base import OsAdapter


class DebianUbuntuAdapter(OsAdapter):
    """Ubuntu / Debian implementation."""

    family: str = OS_FAMILY_DEBIAN

    def parse_os_family(self, os_id: str, id_like: str) -> bool:
        tokens = {os_id.lower().strip(), *id_like.lower().split()}
        return bool(tokens.intersection({"ubuntu", "debian", "linuxmint", "pop"}))

    def inspect_firewall_command(self) -> str:
        return "command -v ufw >/dev/null 2>&1 && ufw status || echo '__UFW_NOT_INSTALLED__'"

    def healthcheck_curl_command(self, port: int, path: str) -> str:
        url = f"http://127.0.0.1:{int(port)}{path}"
        return (
            f"curl -fsS -o /dev/null -w '%{{http_code}}' --max-time 5 {quote_arg(url)}"
            " 2>/dev/null || echo '000'"
        )


def resolve_os_adapter(os_id: str, id_like: str) -> OsAdapter | None:
    """Return matching OS adapter or None when unsupported."""
    adapter = DebianUbuntuAdapter()
    if adapter.parse_os_family(os_id, id_like):
        return adapter
    return None
