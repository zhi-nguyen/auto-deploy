"""Idempotent Nginx reverse proxy & Certbot SSL operations.

Uses a separate include snippet (/etc/nginx/snippets/autodeploy-<domain>.conf) so
Certbot-managed SSL directives inside /etc/nginx/sites-available/<domain> are never
overwritten on re-deploy.
"""

from __future__ import annotations

import asyncio
import posixpath
import uuid
from collections.abc import Callable

from app.core.constants import (
    CERTBOT_MANAGED_MARKERS,
    NGINX_CONFD_DIR,
    NGINX_SITES_AVAILABLE_DIR,
    NGINX_SITES_ENABLED_DIR,
    OS_FAMILY_RHEL,
    POSIX_FILE_MODE,
)
from app.core.security import quote_arg, validate_domain, validate_email
from app.infra.os_adapters.base import OsAdapter
from app.infra.ssh_client import AsyncSSHClient
from app.services.template_gen import (
    generate_nginx_proxy_snippet,
    generate_nginx_site_config,
    nginx_snippet_path,
)


def is_certbot_managed(site_content: str) -> bool:
    """Return True if an existing Nginx site config already contains SSL/Certbot directives."""
    lower = site_content.lower()
    return any(marker.lower() in lower for marker in CERTBOT_MANAGED_MARKERS)


async def configure_nginx_site(
    ssh: AsyncSSHClient,
    adapter: OsAdapter,
    domain: str,
    app_port: int,
    *,
    is_static: bool = False,
    static_root: str = "",
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> bool:
    """Idempotently configure Nginx reverse proxy/static site without breaking Certbot SSL.

    Returns True when an existing Certbot-managed SSL block was detected and preserved.
    """
    safe_domain = validate_domain(domain)
    snippet_file = nginx_snippet_path(safe_domain)
    is_rhel = adapter.family == OS_FAMILY_RHEL
    if is_rhel:
        site_filename = posixpath.basename(snippet_file)
        site_available = posixpath.join(NGINX_CONFD_DIR, site_filename)
        site_enabled: str | None = None
    else:
        site_available = posixpath.join(NGINX_SITES_AVAILABLE_DIR, safe_domain)
        site_enabled = posixpath.join(NGINX_SITES_ENABLED_DIR, safe_domain)

    # Install Nginx if absent.
    check_nginx = await ssh.run_command(
        "command -v nginx >/dev/null 2>&1 && echo OK || echo MISSING",
        check=False,
    )
    if "OK" not in check_nginx.stdout:
        if on_log:
            on_log("Nginx not found — installing...")
        await ssh.run_command(
            adapter.install_nginx_command(),
            on_stdout=on_log,
            on_stderr=on_log,
            use_sudo=True,
            cancel_event=cancel_event,
            check=True,
        )

    suffix = uuid.uuid4().hex[:10]
    tmp_snippet = f"/tmp/autodeploy-snip-{suffix}.conf"
    tmp_site = f"/tmp/autodeploy-site-{suffix}.conf"
    bak_snippet = f"{snippet_file}.autodeploy.bak"
    bak_site = f"{site_available}.autodeploy.bak"
    wrote_site = False
    preserved_ssl = False

    try:
        # Update only the dedicated include snippet after backing up the previous version.
        snippet_content = generate_nginx_proxy_snippet(
            app_port,
            is_static=is_static,
            static_root=static_root,
        )
        await ssh.upload_bytes(snippet_content.encode("utf-8"), tmp_snippet, mode=POSIX_FILE_MODE)
        await ssh.run_command(
            f"install -d -m 0755 {quote_arg(posixpath.dirname(snippet_file))} && "
            f"([ -f {quote_arg(snippet_file)} ] && cp -p {quote_arg(snippet_file)} {quote_arg(bak_snippet)} || rm -f {quote_arg(bak_snippet)}) && "
            f"install -m 0644 -o root -g root {quote_arg(tmp_snippet)} {quote_arg(snippet_file)}",
            use_sudo=True,
            cancel_event=cancel_event,
            check=True,
        )

        existing_res = await ssh.run_command(
            f"cat {quote_arg(site_available)} 2>/dev/null || true",
            use_sudo=True,
            check=False,
        )
        existing_text = existing_res.stdout

        if existing_text.strip() and is_certbot_managed(existing_text):
            preserved_ssl = True
            if on_log:
                on_log(
                    f"Existing Certbot/SSL config detected at {site_available} — "
                    "preserving SSL directives (updated snippet only)."
                )
        else:
            site_content = generate_nginx_site_config(safe_domain, snippet_file)
            await ssh.upload_bytes(site_content.encode("utf-8"), tmp_site, mode=POSIX_FILE_MODE)
            link_cmd = (
                f" && ln -sfn {quote_arg(site_available)} {quote_arg(site_enabled)}"
                if site_enabled
                else ""
            )
            await ssh.run_command(
                f"install -d -m 0755 {quote_arg(posixpath.dirname(site_available))} && "
                f"([ -f {quote_arg(site_available)} ] && cp -p {quote_arg(site_available)} {quote_arg(bak_site)} || rm -f {quote_arg(bak_site)}) && "
                f"install -m 0644 -o root -g root {quote_arg(tmp_site)} {quote_arg(site_available)}"
                f"{link_cmd}",
                use_sudo=True,
                cancel_event=cancel_event,
                check=True,
            )
            wrote_site = True

        # Always validate configuration syntax before reloading Nginx; restore backup on failure.
        sd_probe = await ssh.run_command(
            "[ -d /run/systemd/system ] && echo YES || echo NO",
            check=False,
        )
        reload_cmd = (
            "nginx -t && nginx -s reload"
            if sd_probe.stdout.strip() == "NO"
            else "nginx -t && systemctl reload nginx"
        )
        try:
            await ssh.run_command(
                reload_cmd,
                on_stdout=on_log,
                on_stderr=on_log,
                use_sudo=True,
                cancel_event=cancel_event,
                check=True,
            )
        except (Exception, asyncio.CancelledError):
            restore_cmds = [
                f"([ -f {quote_arg(bak_snippet)} ] && mv -f {quote_arg(bak_snippet)} {quote_arg(snippet_file)} || rm -f {quote_arg(snippet_file)})"
            ]
            if wrote_site:
                unlink_cmd = f" && rm -f {quote_arg(site_enabled)}" if site_enabled else ""
                restore_cmds.append(
                    f"([ -f {quote_arg(bak_site)} ] && mv -f {quote_arg(bak_site)} {quote_arg(site_available)} || (rm -f {quote_arg(site_available)}{unlink_cmd}))"
                )
            await ssh.run_command(" && ".join(restore_cmds), use_sudo=True, check=False)
            if on_log:
                on_log("Nginx config test failed — restored previous Nginx config backup.")
            raise

        await ssh.run_command(
            f"rm -f {quote_arg(bak_snippet)} {quote_arg(bak_site)}",
            use_sudo=True,
            check=False,
        )
    finally:
        await ssh.run_command(
            f"rm -f {quote_arg(tmp_snippet)} {quote_arg(tmp_site)}",
            check=False,
        )
    if on_log:
        on_log(f"Nginx configured and reloaded for {safe_domain}.")
    return preserved_ssl


async def issue_certbot_ssl(
    ssh: AsyncSSHClient,
    adapter: OsAdapter,
    domain: str,
    email: str,
    *,
    cancel_event: asyncio.Event | None = None,
    on_log: Callable[[str], None] | None = None,
) -> None:
    """Install Certbot if missing and request/renew Let's Encrypt certificate."""
    safe_domain = validate_domain(domain)
    safe_email = validate_email(email)

    check_certbot = await ssh.run_command(
        "command -v certbot >/dev/null 2>&1 && echo OK || echo MISSING",
        check=False,
    )
    if "OK" not in check_certbot.stdout:
        if on_log:
            on_log("Certbot not found — installing...")
        await ssh.run_command(
            adapter.install_certbot_command(),
            on_stdout=on_log,
            on_stderr=on_log,
            use_sudo=True,
            cancel_event=cancel_event,
            check=True,
        )

    cmd = (
        "certbot --nginx --non-interactive --agree-tos --redirect "
        f"-m {quote_arg(safe_email)} -d {quote_arg(safe_domain)}"
    )
    await ssh.run_command(
        cmd,
        on_stdout=on_log,
        on_stderr=on_log,
        use_sudo=True,
        cancel_event=cancel_event,
        check=True,
    )
    if on_log:
        on_log(f"Certbot SSL enabled for https://{safe_domain}.")
