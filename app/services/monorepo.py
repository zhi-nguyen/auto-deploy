"""Multi-service monorepo scanner and unified compose.yaml generator."""

from __future__ import annotations

from pathlib import Path

from app.core.constants import (
    DEFAULT_DOCKER_STATIC_HOST_PORT,
    DEFAULT_PORT_STATIC,
    MONOREPO_CANDIDATE_DIRS,
    STACK_CUSTOM,
    STACK_STATIC,
    STACK_VITE_SPA,
)
from app.core.security import validate_service_name
from app.models.phase3 import (
    MonorepoComposeRequest,
    MonorepoComposeResponse,
    MonorepoScanResult,
    MonorepoServiceInfo,
)
from app.services.stack_detector import detect_stack
from app.services.template_gen import generate_dockerfile

_ADDON_MARKERS: dict[str, tuple[str, ...]] = {
    "redis": ("redis", "celery", "bullmq", "ioredis"),
    "postgres": ("psycopg", "asyncpg", "pg", "postgres", "prisma", "sqlalchemy"),
}


def _detect_addons_in_dir(service_dir: Path) -> list[str]:
    corpus = ""
    for fname in ("requirements.txt", "pyproject.toml", "package.json", "Pipfile"):
        candidate = service_dir / fname
        if candidate.is_file():
            try:
                corpus += "\n" + candidate.read_text(encoding="utf-8", errors="ignore").lower()
            except OSError:
                continue
    addons: list[str] = []
    for addon_name, keywords in _ADDON_MARKERS.items():
        if any(kw in corpus for kw in keywords):
            addons.append(addon_name)
    return addons


def scan_monorepo(local_path: str) -> MonorepoScanResult:
    """Detect sibling services inside a monorepo directory (e.g. frontend/ + backend/)."""
    root = Path(local_path).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Local folder does not exist: {local_path}")
    if not root.is_dir():
        raise NotADirectoryError(f"Path is not a directory: {local_path}")

    services: list[MonorepoServiceInfo] = []
    suggested_addons: set[str] = set()

    for candidate_name in MONOREPO_CANDIDATE_DIRS:
        sub = root / candidate_name
        if not sub.is_dir():
            continue
        stack = detect_stack(str(sub))
        if stack.stack_id == STACK_CUSTOM:
            continue
        addons = _detect_addons_in_dir(sub)
        suggested_addons.update(addons)
        services.append(
            MonorepoServiceInfo(
                name=validate_service_name(candidate_name),
                relative_path=candidate_name,
                stack=stack,
                detected_addons=addons,
            )
        )

    is_mono = len(services) >= 2
    notes: list[str] = []
    if is_mono:
        notes.append("Detected multi-service monorepo. Review ports to ensure no conflicts.")
    elif len(services) == 1:
        notes.append("Found 1 recognizable subdirectory service.")
    else:
        notes.append("No standard monorepo subdirectories detected (frontend/backend/api/worker).")

    return MonorepoScanResult(
        is_monorepo=is_mono,
        root_path=str(root),
        services=services,
        suggested_addons=sorted(suggested_addons),
        notes=notes,
    )


def generate_monorepo_compose(request: MonorepoComposeRequest) -> MonorepoComposeResponse:
    """Generate a unified compose.yaml (127.0.0.1 loopback binding + private network)."""
    lines: list[str] = ["services:"]
    dockerfiles: dict[str, str] = {}
    used_ports: set[int] = set()
    depends_addons: list[str] = []
    if request.include_postgres:
        depends_addons.append("postgres")
    if request.include_redis:
        depends_addons.append("redis")

    for svc in request.services:
        safe_name = validate_service_name(svc.name)
        is_static = svc.stack.stack_id in {STACK_STATIC, STACK_VITE_SPA}
        port = (
            DEFAULT_DOCKER_STATIC_HOST_PORT
            if is_static and svc.stack.app_port == DEFAULT_PORT_STATIC and request.bind_loopback
            else svc.stack.app_port
        )
        while port in used_ports:
            port += 1
        used_ports.add(port)
        container_port = DEFAULT_PORT_STATIC if is_static else svc.stack.app_port
        host_prefix = "127.0.0.1:" if request.bind_loopback else ""

        lines.extend(
            [
                f"  {safe_name}:",
                "    build:",
                f"      context: ./{svc.relative_path}",
                "    restart: unless-stopped",
                "    env_file:",
                "      - ../../shared/.env",
                "    ports:",
                f'      - "{host_prefix}{port}:{container_port}"',
            ]
        )
        if depends_addons and not is_static:
            lines.append("    depends_on:")
            for addon in depends_addons:
                lines.append(f"      - {addon}")
        lines.append("    networks:\n      - app_net")

        has_req = "requirements.txt" in svc.stack.markers_found or not svc.stack.markers_found
        pm = "npm"
        if svc.stack.install_command.startswith("pnpm"):
            pm = "pnpm"
        elif svc.stack.install_command.startswith("yarn"):
            pm = "yarn"
        dockerfiles[f"{svc.relative_path}/Dockerfile"] = generate_dockerfile(
            svc.stack.stack_id,
            container_port,
            svc.stack.build_command,
            svc.stack.start_command,
            has_requirements_txt=has_req,
            package_manager=pm,
        )

    volumes: list[str] = []
    if request.include_postgres:
        lines.extend(
            [
                "  postgres:",
                "    image: postgres:16-alpine",
                "    restart: unless-stopped",
                "    environment:",
                "      POSTGRES_DB: ${POSTGRES_DB:-app}",
                "      POSTGRES_USER: ${POSTGRES_USER:-app}",
                "      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD in shared/.env}",
                "    volumes:",
                "      - postgres_data:/var/lib/postgresql/data",
                "    networks:",
                "      - app_net",
            ]
        )
        volumes.append("  postgres_data:")

    if request.include_redis:
        lines.extend(
            [
                "  redis:",
                "    image: redis:7-alpine",
                "    restart: unless-stopped",
                "    command: [\"redis-server\", \"--appendonly\", \"yes\"]",
                "    volumes:",
                "      - redis_data:/data",
                "    networks:",
                "      - app_net",
            ]
        )
        volumes.append("  redis_data:")

    lines.extend(["", "networks:", "  app_net:", "    driver: bridge"])
    if volumes:
        lines.extend(["", "volumes:", *volumes])

    return MonorepoComposeResponse(
        compose_yaml="\n".join(lines) + "\n",
        dockerfiles=dockerfiles,
    )
