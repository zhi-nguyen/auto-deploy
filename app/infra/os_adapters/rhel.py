"""OS adapter for RHEL-like distributions (CentOS Stream, AlmaLinux, Rocky, Fedora)."""

from __future__ import annotations

from app.core.constants import OS_FAMILY_RHEL
from app.core.security import quote_arg
from app.infra.os_adapters.base import OsAdapter


class RhelAdapter(OsAdapter):
    """RHEL-like implementation using dnf, firewalld, and systemctl."""

    family: str = OS_FAMILY_RHEL

    def parse_os_family(self, os_id: str, id_like: str) -> bool:
        tokens = {os_id.lower().strip(), *id_like.lower().split()}
        return bool(tokens.intersection({"rhel", "centos", "almalinux", "rocky", "fedora"}))

    def inspect_firewall_command(self) -> str:
        return (
            "if command -v firewall-cmd >/dev/null 2>&1; then "
            "firewall-cmd --state 2>&1; firewall-cmd --list-services 2>&1; firewall-cmd --list-ports 2>&1; "
            "elif command -v ufw >/dev/null 2>&1; then ufw status; "
            "else echo '__UFW_NOT_INSTALLED__'; fi"
        )

    def healthcheck_curl_command(self, port: int, path: str) -> str:
        url = f"http://127.0.0.1:{int(port)}{path}"
        return (
            f"curl -fsS -o /dev/null -w '%{{http_code}}' --max-time 5 {quote_arg(url)}"
            " 2>/dev/null || echo '000'"
        )

    def install_docker_commands(self, target_user: str) -> list[str]:
        cmds = [
            "dnf -y install dnf-plugins-core curl",
            ". /etc/os-release && "
            "if [ \"${ID}\" = \"fedora\" ]; then "
            "dnf config-manager --add-repo https://download.docker.com/linux/fedora/docker-ce.repo; "
            "else "
            "dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo; "
            "fi",
            "dnf -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin && "
            "systemctl enable --now docker",
        ]
        if target_user != "root":
            cmds.append(f"usermod -aG docker {quote_arg(target_user)}")
        return cmds

    def install_nginx_command(self) -> str:
        return "dnf -y install nginx && systemctl enable --now nginx"

    def install_certbot_command(self) -> str:
        return (
            ". /etc/os-release && "
            "if [ \"${ID}\" != \"fedora\" ]; then dnf -y install epel-release || true; fi && "
            "dnf -y install certbot python3-certbot-nginx"
        )

    def install_git_command(self) -> str:
        return "dnf -y install git"
