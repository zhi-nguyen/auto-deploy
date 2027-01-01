"""VPS pre-flight inspection: OS, RAM/Swap/Disk, sudo, ufw, and installed tools."""

from __future__ import annotations

import re

from app.core.constants import (
    LOW_DISK_THRESHOLD_MB,
    LOW_RAM_THRESHOLD_MB,
    OS_FAMILY_DEBIAN,
    OS_FAMILY_UNSUPPORTED,
    RECOMMENDED_SWAP_MB,
    WEB_PORTS_TO_CHECK,
)
from app.core.security import quote_arg
from app.infra.os_adapters.debian_ubuntu import DebianUbuntuAdapter, resolve_os_adapter
from app.infra.ssh_client import AsyncSSHClient
from app.models.connection import (
    ConnectionCheckResult,
    ToolAvailability,
    UfwStatus,
    VPSConfig,
)


def _parse_kv_output(raw: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for line in raw.splitlines():
        if "=" in line:
            key, val = line.split("=", 1)
            data[key.strip()] = val.strip().strip('"')
    return data


def _parse_int(value: str, default: int = 0) -> int:
    match = re.search(r"\d+", value or "")
    return int(match.group(0)) if match else default


def _parse_ufw(raw: str) -> UfwStatus:
    if "__UFW_NOT_INSTALLED__" in raw:
        return UfwStatus(installed=False, active=False, raw_summary="firewall not installed")
    lower = raw.lower()
    # Support both ufw and firewalld outputs (use token matching so 'http' never matches 'https').
    lines = [ln.strip() for ln in lower.splitlines() if ln.strip()]
    if lines and lines[0] == "running":
        tokens = set(lower.split())
        return UfwStatus(
            installed=True,
            active=True,
            allows_80=("http" in tokens or "80/tcp" in tokens or "80" in tokens),
            allows_443=("https" in tokens or "443/tcp" in tokens or "443" in tokens),
            raw_summary="firewalld: running",
        )
    active = "status: active" in lower
    allows_80 = bool(re.search(r"\b(80/tcp|80|http|nginx full|nginx http)\b.*allow", lower))
    allows_443 = bool(re.search(r"\b(443/tcp|443|https|nginx full|nginx https)\b.*allow", lower))
    summary_line = raw.splitlines()[0].strip() if raw.splitlines() else ""
    return UfwStatus(
        installed=True,
        active=active,
        allows_80=allows_80,
        allows_443=allows_443,
        raw_summary=summary_line,
    )


async def inspect_vps(ssh: AsyncSSHClient, config: VPSConfig) -> ConnectionCheckResult:
    """Run non-destructive pre-flight checks on the target VPS."""
    warnings: list[str] = []

    os_res = await ssh.run_command("cat /etc/os-release 2>/dev/null || true")
    os_data = _parse_kv_output(os_res.stdout)
    os_id = os_data.get("ID", "")
    os_like = os_data.get("ID_LIKE", "")
    os_pretty = os_data.get("PRETTY_NAME", os_id or "Unknown Linux")

    adapter = resolve_os_adapter(os_id, os_like)
    os_supported = adapter is not None
    os_family = adapter.family if adapter else OS_FAMILY_UNSUPPORTED
    if not os_supported:
        warnings.append(
            f"OS '{os_pretty}' is not officially supported in MVP (Ubuntu/Debian recommended)."
        )

    hw_cmd = (
        "echo CPU=$(nproc 2>/dev/null || echo 0);"
        "echo RAM_TOTAL=$(free -m 2>/dev/null | awk '/^Mem:/ {print $2}');"
        "echo RAM_AVAIL=$(free -m 2>/dev/null | awk '/^Mem:/ {print $7}');"
        "echo SWAP_TOTAL=$(free -m 2>/dev/null | awk '/^Swap:/ {print $2}');"
        f"PARENT=$(dirname {quote_arg(config.vps_path)});"
        f"if [ -d {quote_arg(config.vps_path)} ]; then DF_TARGET={quote_arg(config.vps_path)}; "
        "elif [ -d \"$PARENT\" ]; then DF_TARGET=\"$PARENT\"; else DF_TARGET=/; fi;"
        "echo DISK_FREE=$(df -Pm \"$DF_TARGET\" 2>/dev/null | awk 'NR==2 {print $4}');"
        "echo IS_ROOT=$([ \"$(id -u)\" -eq 0 ] && echo 1 || echo 0);"
        "echo SUDO_NP=$(sudo -n true 2>/dev/null && echo 1 || echo 0);"
        f"echo PATH_EXISTS=$([ -e {quote_arg(config.vps_path)} ] && echo 1 || echo 0);"
        f"echo PATH_WRITABLE=$( ( [ -d {quote_arg(config.vps_path)} ] && [ -w {quote_arg(config.vps_path)} ] ) "
        "|| ( [ ! -e "
        f"{quote_arg(config.vps_path)} ] && [ -w \"$PARENT\" ] ) && echo 1 || echo 0);"
    )
    hw_res = await ssh.run_command(hw_cmd)
    hw = _parse_kv_output(hw_res.stdout)

    cpu_cores = _parse_int(hw.get("CPU", "0"))
    ram_total_mb = _parse_int(hw.get("RAM_TOTAL", "0"))
    ram_available_mb = _parse_int(hw.get("RAM_AVAIL", "0"))
    swap_total_mb = _parse_int(hw.get("SWAP_TOTAL", "0"))
    disk_free_mb = _parse_int(hw.get("DISK_FREE", "0"))
    is_root = hw.get("IS_ROOT") == "1"
    sudo_nopasswd = is_root or hw.get("SUDO_NP") == "1"
    path_exists = hw.get("PATH_EXISTS") == "1"
    path_writable = hw.get("PATH_WRITABLE") == "1"

    if ram_total_mb and ram_total_mb <= LOW_RAM_THRESHOLD_MB and swap_total_mb < RECOMMENDED_SWAP_MB:
        warnings.append(
            f"Low RAM detected ({ram_total_mb} MB) with swap {swap_total_mb} MB. "
            "Building Node/Next.js or Docker images on VPS may trigger OOM. "
            "Consider enabling 1-2 GB swap or building artifacts locally."
        )
    if disk_free_mb and disk_free_mb < LOW_DISK_THRESHOLD_MB:
        warnings.append(
            f"Low free disk space ({disk_free_mb} MB). Prune unused images/files before deploying."
        )
    if not is_root and not sudo_nopasswd and not config.sudo_password:
        warnings.append(
            f"User '{config.vps_user}' is not root and lacks NOPASSWD sudo. "
            "Provide SUDO_PASSWORD in RAM or configure NOPASSWD if system commands are needed."
        )
    if not path_writable and not sudo_nopasswd and not config.sudo_password:
        warnings.append(
            f"VPS_PATH '{config.vps_path}' is not writable by '{config.vps_user}'."
        )

    active_adapter = adapter or DebianUbuntuAdapter()
    ufw_res = await ssh.run_command(
        active_adapter.inspect_firewall_command(),
        use_sudo=not is_root and (sudo_nopasswd or bool(config.sudo_password)),
    )
    ufw = _parse_ufw(ufw_res.stdout)
    if ufw.active:
        missing_ports = [
            str(port)
            for port in WEB_PORTS_TO_CHECK
            if (port == 80 and not ufw.allows_80) or (port == 443 and not ufw.allows_443)
        ]
        if missing_ports:
            warnings.append(
                f"ufw is active but port(s) {', '.join(missing_ports)} appear closed. "
                "Remember Docker port publishing can bypass ufw unless bound to 127.0.0.1."
            )

    tools_cmd = (
        "for t in git docker nginx certbot node python3 pm2 systemctl; do "
        "if command -v $t >/dev/null 2>&1; then "
        "if [ \"$t\" = \"nginx\" ]; then v=$(nginx -v 2>&1 | head -n 1); "
        "else v=$($t --version 2>&1 | head -n 1); fi; echo \"$t=$v\"; "
        "else echo \"$t=\"; fi; done; "
        "if docker compose version >/dev/null 2>&1; then "
        "echo \"docker_compose=$(docker compose version 2>&1 | head -n 1)\"; "
        "else echo \"docker_compose=\"; fi; "
        "if command -v docker >/dev/null 2>&1; then "
        "(docker info >/dev/null 2>&1 && echo \"docker_access=1\" || echo \"docker_access=0\"); "
        "else echo \"docker_access=\"; fi; "
        "if command -v python3 >/dev/null 2>&1; then "
        "(python3 -c 'import venv, ensurepip' >/dev/null 2>&1 && echo \"py_venv=1\" || echo \"py_venv=0\"); "
        "else echo \"py_venv=\"; fi"
    )
    tools_res = await ssh.run_command(tools_cmd)
    td = _parse_kv_output(tools_res.stdout)
    if td.get("docker") and not is_root and td.get("docker_access") == "0":
        warnings.append(
            f"Docker is installed, but user '{config.vps_user}' cannot access docker.sock "
            "(not in the 'docker' group or daemon is stopped)."
        )
    if td.get("python3") and td.get("py_venv") == "0":
        warnings.append(
            "python3-venv / ensurepip is missing on this VPS. "
            "Install it (e.g. 'sudo apt install -y python3-venv') before deploying Python Native apps."
        )
    tools = ToolAvailability(
        git=td.get("git") or None,
        docker=td.get("docker") or None,
        docker_compose=td.get("docker_compose") or None,
        nginx=td.get("nginx") or None,
        certbot=td.get("certbot") or None,
        node=td.get("node") or None,
        python3=td.get("python3") or None,
        pm2=td.get("pm2") or None,
        systemctl=td.get("systemctl") or None,
    )

    return ConnectionCheckResult(
        connected=True,
        host_fingerprint=ssh.host_fingerprint,
        os_id=os_id,
        os_pretty_name=os_pretty,
        os_family=os_family if os_supported else OS_FAMILY_DEBIAN,
        os_supported=os_supported,
        cpu_cores=cpu_cores,
        ram_total_mb=ram_total_mb,
        ram_available_mb=ram_available_mb,
        swap_total_mb=swap_total_mb,
        disk_free_mb=disk_free_mb,
        is_root=is_root,
        sudo_nopasswd=sudo_nopasswd,
        path_exists=path_exists,
        path_writable=path_writable,
        ufw=ufw,
        tools=tools,
        warnings=warnings,
    )
