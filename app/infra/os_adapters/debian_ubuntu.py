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

    def install_docker_commands(self, target_user: str) -> list[str]:
        cmds = [
            "export DEBIAN_FRONTEND=noninteractive && apt-get update -y && "
            "apt-get install -y ca-certificates curl gnupg",
            "install -m 0755 -d /etc/apt/keyrings && "
            ". /etc/os-release && "
            "curl -fsSL https://download.docker.com/linux/${ID}/gpg -o /etc/apt/keyrings/docker.asc && "
            "chmod a+r /etc/apt/keyrings/docker.asc && "
            'echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] '
            'https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" '
            "> /etc/apt/sources.list.d/docker.list",
            "export DEBIAN_FRONTEND=noninteractive && apt-get update -y && "
            "apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin && "
            "systemctl enable --now docker",
        ]
        if target_user != "root":
            cmds.append(f"usermod -aG docker {quote_arg(target_user)}")
        return cmds

    def install_nginx_command(self) -> str:
        return "export DEBIAN_FRONTEND=noninteractive && apt-get update -y && apt-get install -y nginx && systemctl enable --now nginx"

    def install_certbot_command(self) -> str:
        return "export DEBIAN_FRONTEND=noninteractive && apt-get update -y && apt-get install -y certbot python3-certbot-nginx"

    def install_git_command(self) -> str:
        return "export DEBIAN_FRONTEND=noninteractive && apt-get update -y && apt-get install -y git"


def resolve_os_adapter(os_id: str, id_like: str) -> OsAdapter | None:
    """Return matching OS adapter (Debian/Ubuntu or RHEL-like) or None when unsupported."""
    from app.infra.os_adapters.rhel import RhelAdapter

    for adapter in (DebianUbuntuAdapter(), RhelAdapter()):
        if adapter.parse_os_family(os_id, id_like):
            return adapter
    return None
