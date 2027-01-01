"""Application-wide constants to avoid magic numbers and strings."""

from __future__ import annotations

from pathlib import PurePosixPath

# Network / server defaults
DEFAULT_APP_HOST: str = "127.0.0.1"
DEFAULT_APP_PORT: int = 8765
ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})

# Session authentication
SESSION_TOKEN_BYTES: int = 32
SESSION_COOKIE_NAME: str = "auto_deploy_session"
SESSION_HEADER_NAME: str = "X-Session-Token"
SESSION_QUERY_PARAM: str = "token"

# SSH & execution defaults
DEFAULT_SSH_PORT: int = 22
MIN_PORT: int = 1
MAX_PORT: int = 65535
DEFAULT_SSH_CONNECT_TIMEOUT_SECONDS: int = 15
DEFAULT_SSH_COMMAND_TIMEOUT_SECONDS: int = 600
DEFAULT_SSH_KEEPALIVE_INTERVAL_SECONDS: int = 15
REMOTE_CANCEL_GRACE_SECONDS: float = 3.0

# Healthcheck defaults
DEFAULT_HEALTHCHECK_TIMEOUT_SECONDS: int = 60
DEFAULT_HEALTHCHECK_INTERVAL_SECONDS: int = 3
HTTP_OK_MIN: int = 200
HTTP_OK_MAX: int = 399

# VPS inspection thresholds
LOW_RAM_THRESHOLD_MB: int = 2048
RECOMMENDED_SWAP_MB: int = 1024
LOW_DISK_THRESHOLD_MB: int = 2048
WEB_PORTS_TO_CHECK: tuple[int, ...] = (80, 443)

# Secret redaction
REDACTED_PLACEHOLDER: str = "***REDACTED***"
MIN_SECRET_MASK_LENGTH: int = 4
SENSITIVE_ENV_KEY_MARKERS: tuple[str, ...] = (
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PASS",
    "TOKEN",
    "KEY",
    "CREDENTIAL",
    "AUTH",
    "DATABASE_URL",
    "REDIS_URL",
    "DSN",
    "PRIVATE",
    "CERT",
    "SALT",
    "SIGNATURE",
    "WEBHOOK",
    "BEARER",
    "COOKIE",
    "SESSION",
)
NON_SECRET_ENV_VALUES: frozenset[str] = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "dev",
        "prod",
        "stage",
        "test",
        "development",
        "production",
        "staging",
        "testing",
        "local",
        "localhost",
        "0.0.0.0",
        "127.0.0.1",
        "info",
        "debug",
        "warn",
        "warning",
        "error",
        "critical",
        "utf-8",
        "utf8",
    }
)
NON_SECRET_ENV_KEYS: frozenset[str] = frozenset(
    {
        "APP_NAME",
        "APP_ENV",
        "NODE_ENV",
        "ENV",
        "ENVIRONMENT",
        "LOG_LEVEL",
        "HOST",
        "PORT",
        "HOST_NAME",
        "HOSTNAME",
        "TZ",
        "TIMEZONE",
        "LANG",
        "LC_ALL",
        "DEBUG",
        "WORKERS",
        "THREADS",
        "PUBLIC_URL",
        "SITE_URL",
        "BASE_URL",
        "DOMAIN",
        "FRONTEND_URL",
    }
)

# Packaging defaults (Windows -> Linux)
ARCHIVE_GZIP_COMPRESS_LEVEL: int = 6
POSIX_EXEC_MODE: int = 0o755
POSIX_FILE_MODE: int = 0o644
POSIX_DIR_MODE: int = 0o755
POSIX_ENV_FILE_MODE: int = 0o600
DEFAULT_IGNORE_PATTERNS: tuple[str, ...] = (
    ".git",
    ".git/**",
    "node_modules",
    "node_modules/**",
    ".venv",
    ".venv/**",
    "venv",
    "venv/**",
    "__pycache__",
    "__pycache__/**",
    "*.pyc",
    "*.pyo",
    ".pytest_cache",
    ".pytest_cache/**",
    ".mypy_cache",
    ".mypy_cache/**",
    ".ruff_cache",
    ".ruff_cache/**",
    ".DS_Store",
    "Thumbs.db",
    "*.tar.gz",
    "*.zip",
    ".env",
    ".env.*",
    "!.env.example",
    "!.env.sample",
    "!.env.template",
)
TEXT_LF_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".sh",
        ".bash",
        ".zsh",
        ".env",
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".py",
        ".js",
        ".ts",
        ".mjs",
        ".cjs",
        ".json",
        ".service",
        ".nginx",
    }
)
TEXT_LF_FILENAMES: frozenset[str] = frozenset(
    {
        "Dockerfile",
        "Makefile",
        "Procfile",
        "entrypoint",
        "docker-entrypoint",
    }
)
EXEC_SCRIPT_EXTENSIONS: frozenset[str] = frozenset({".sh", ".bash"})
DEPLOYIGNORE_FILENAME: str = ".deployignore"
FOLDER_PICKER_TIMEOUT_SECONDS: int = 120

# Native release layout
RELEASES_DIR_NAME: str = "releases"
SHARED_DIR_NAME: str = "shared"
CURRENT_SYMLINK_NAME: str = "current"
ENV_FILENAME: str = ".env"
PIDS_DIR_NAME: str = "pids"
DEFAULT_SHARED_ITEMS: tuple[str, ...] = (".env", "data", "media", "logs")
DEFAULT_MAX_RELEASES_TO_KEEP: int = 5
DOCKER_PREV_TAG_SUFFIX: str = "prev"
DOCKER_INTERNAL_BIND_HOST: str = "0.0.0.0"
DEFAULT_DOCKER_STATIC_HOST_PORT: int = 8080
SYSTEMD_UNIT_PREFIX: str = "autodeploy-"
MAX_JOBS_RETAINED: int = 100

# Forbidden destructive target paths
FORBIDDEN_VPS_ROOT_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/media",
        "/mnt",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/srv",
        "/sys",
        "/tmp",
        "/usr",
        "/var",
        "/var/www",
        "/var/lib",
    }
)

# Log levels & statuses
LOG_LEVEL_INFO: str = "INFO"
LOG_LEVEL_WARN: str = "WARN"
LOG_LEVEL_ERROR: str = "ERROR"
LOG_LEVEL_SUCCESS: str = "SUCCESS"
LOG_LEVEL_CMD: str = "CMD"

JOB_STATUS_PENDING: str = "PENDING"
JOB_STATUS_RUNNING: str = "RUNNING"
JOB_STATUS_SUCCESS: str = "SUCCESS"
JOB_STATUS_FAILED: str = "FAILED"
JOB_STATUS_CANCELLED: str = "CANCELLED"

STEP_STATUS_PENDING: str = "PENDING"
STEP_STATUS_RUNNING: str = "RUNNING"
STEP_STATUS_SUCCESS: str = "SUCCESS"
STEP_STATUS_FAILED: str = "FAILED"
STEP_STATUS_SKIPPED: str = "SKIPPED"
STEP_STATUS_CANCELLED: str = "CANCELLED"

# Supported OS families
OS_FAMILY_DEBIAN: str = "debian"
OS_FAMILY_RHEL: str = "rhel"
OS_FAMILY_UNSUPPORTED: str = "unsupported"

# Deploy modes
DEPLOY_MODE_DOCKER: str = "docker"
DEPLOY_MODE_NATIVE: str = "native"

# Stack identifiers
STACK_DOCKER_COMPOSE: str = "docker_compose"
STACK_DOCKERFILE: str = "dockerfile"
STACK_PYTHON_FASTAPI: str = "python_fastapi"
STACK_PYTHON_DJANGO: str = "python_django"
STACK_PYTHON_FLASK: str = "python_flask"
STACK_PYTHON_GENERIC: str = "python_generic"
STACK_NEXTJS: str = "nextjs"
STACK_VITE_SPA: str = "vite_spa"
STACK_NODE_BACKEND: str = "node_backend"
STACK_STATIC: str = "static"
STACK_CUSTOM: str = "custom"

# Docker compose file names (priority order)
COMPOSE_FILENAMES: tuple[str, ...] = (
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
)

# Default ports per stack
DEFAULT_PORT_FASTAPI: int = 8000
DEFAULT_PORT_DJANGO: int = 8000
DEFAULT_PORT_FLASK: int = 5000
DEFAULT_PORT_NODE: int = 3000
DEFAULT_PORT_STATIC: int = 80

# Log buffer limits
MAX_JOB_LOG_EVENTS: int = 2000

# Source types (Phase 2)
SOURCE_TYPE_LOCAL: str = "local"
SOURCE_TYPE_GIT: str = "git"

# Nginx & Certbot paths (Phase 2)
NGINX_SITES_AVAILABLE_DIR: str = "/etc/nginx/sites-available"
NGINX_SITES_ENABLED_DIR: str = "/etc/nginx/sites-enabled"
NGINX_CONFD_DIR: str = "/etc/nginx/conf.d"
NGINX_SNIPPETS_DIR: str = "/etc/nginx/snippets"
MAX_NGINX_SNIPPET_DOMAIN_LEN: int = 64
CERTBOT_MANAGED_MARKERS: tuple[str, ...] = ("ssl_certificate", "managed by Certbot")
RESERVED_NGINX_PORTS: frozenset[int] = frozenset({80, 443})

# Local build output defaults (Phase 2)
ALLOWED_LOCAL_BUILD_TOOLS: frozenset[str] = frozenset({"npm", "pnpm", "yarn"})
DEFAULT_STATIC_BUILD_DIRS: tuple[str, ...] = ("dist", "build", "out")

# Profiles, keyring & deploy history (Phase 3)
KEYRING_SERVICE_NAME: str = "auto-deploy-vps"
DEFAULT_PROFILES_PATH: str = "data/profiles.json"
DEFAULT_HISTORY_PATH: str = "data/history.json"
MAX_HISTORY_ENTRIES: int = 100
MONOREPO_CANDIDATE_DIRS: tuple[str, ...] = (
    "frontend",
    "web",
    "client",
    "ui",
    "backend",
    "api",
    "server",
    "worker",
    "celery",
)


def is_forbidden_root_path(path: PurePosixPath) -> bool:
    """Return True if path matches a critical system root or shallow directory."""
    normalized = str(path)
    return normalized in FORBIDDEN_VPS_ROOT_PATHS or len(path.parts) < 3
