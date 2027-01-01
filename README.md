# Auto Deploy VPS (Local Web UI)

**English** | [Tiếng Việt](README.vi.md)

Local Windows-to-Linux deployment tool built with **FastAPI + AsyncSSH + vanilla Web UI** (no external CDN assets). Supports **Native** (`releases/` + `shared/` + `current`) and **Docker** (Compose / Dockerfile / auto-generated templates / Monorepo) deployments over SSH with TOFU host-key verification, live redacted logs, Nginx + Certbot SSL, and rollback.

## Features

### Security & Local Access
- **Loopback-only Web UI:** Binds to `127.0.0.1`, generates a random session token per launch, and enforces `Host` / `Origin` checks on HTTP API and WebSocket endpoints.
- **SSH Host Key Verification (TOFU):** Pins SHA-256 fingerprints in an isolated `data/known_hosts` file and blocks unknown or mismatched keys (never uses `known_hosts=None`).
- **Profiles & Secrets Hygiene:** Stores non-secret host metadata in `data/profiles.json` and secrets only in the OS Keyring. Writes app `.env` to `shared/.env` with `chmod 600`.
- **Smart Secret Redaction:** Line-buffered WebSocket log streaming redacts raw and URL-encoded secrets while avoiding over-masking ordinary config values (e.g., `PORT=8000`, `NODE_ENV=prod`, `APP_NAME=myapp`).
- **Atomic Local Persistence:** Saves `data/profiles.json` and bounded `data/history.json` atomically (`mkstemp` + `os.replace`).

### Pre-flight Inspection & OS Support
- **Ubuntu / Debian** (`apt`, `ufw`, `/etc/nginx/sites-available` + `sites-enabled`) and **RHEL-like** (`dnf`, `firewalld`, EPEL for Certbot, `/etc/nginx/conf.d/`).
- Checks OS compatibility, CPU/RAM/Swap (OOM warning), free disk space, `sudo` status, `VPS_PATH` writability, `ufw`/`firewalld` ports `80`/`443` (token-based parsing), `docker.sock` access for non-root users, **`python3-venv` / `ensurepip` availability**, and installed tool versions (`nginx -v`, Docker, Compose, Git, Node, Python, systemd).

### Source Packaging & Stack Detection
- **Local Folder Upload (Windows → Linux):** Enter a path or open the native `tkinter.filedialog` picker in a subprocess. Supports `.deployignore` (including `!` negation rules), preserves `.env.example`/`.sample`/`.template`, normalizes `CRLF → LF`, sets POSIX `0755`/`0644`, blocks symlinks escaping the project root, and streams large non-script assets.
- **Git Source:** Shallow-clones `https://` repos via ephemeral `GIT_ASKPASS` or `git@`/`ssh://` repos via ephemeral deploy key (`BatchMode=yes`), always wiping temporary files from `/tmp` in `finally` (with a `/tmp noexec` hint on permission errors).
- **Auto Stack Detection & Monorepo:** Priority detection for `compose.yaml`/`Dockerfile`, Python (`FastAPI`/`Django`/`Flask`/Generic), Node (`Next.js`/`Vite SPA`/Backend), Static HTML, and Custom stacks. Scans monorepos (`frontend`/`backend`/`api`/`worker`...) to generate a unified `compose.yaml` (`../../shared/.env`, loopback-bound `127.0.0.1`, port `8080:80` for static/Vite, optional Postgres/Redis) and uploads per-service `extra_dockerfiles`.
- **Optional Local Static Build:** Runs allowlisted `npm`/`pnpm`/`yarn` builds locally (supports custom `local_build_output_dir`) to reduce OOM risk on low-RAM VPS instances.

### Deployment Pipeline, SSL & Rollback
- **Native Mode:** Auto-creates/chowns `VPS_PATH` via `sudo` when needed, preserves committed seed files when symlinking `shared/`, enforces `chmod 600` on seeded `.env`, runs apps via **`systemd`** (`autodeploy-<service>.service` with `.autodeploy.bak` backup/restore on failure) or falls back to **`setsid` + `shared/pids/<service>.pid`** (with literal line-by-line `.env` loading that handles spaces/`&`/`$`). Performs atomic `current` swap and auto-rollback on startup or healthcheck failure.
- **Docker Mode:** Optional Docker Engine + Compose auto-install (with SSH reconnect after `usermod -aG docker`), hardened Dockerfile templates (rewrites `127.0.0.1`/`localhost` → `0.0.0.0`, `pyproject.toml`-only support, `pnpm`/`yarn`, non-root `appuser`, `shlex.split`/`sh -c` for `CMD`), stable `docker compose -p <service_name>` across releases, split Dockerfile build/run (so cancelling a build never rolls back a live container), `shared/` volume mounts, first-deploy failure cleanup when no `:prev` image exists, and Compose / `:prev` rollback.
- **Nginx & Certbot SSL:** Manages an isolated include snippet (`/etc/nginx/snippets/autodeploy-<domain>.conf`, SHA-256 suffix for domains > 64 chars) so Certbot-managed SSL blocks are preserved on redeploy. Backs up and restores configs on `nginx -t` failure or cancellation, and falls back to `nginx -s reload` when `systemd` is not PID 1.
- **Dry-Run, Cancel & Pruning:** Redacted dry-run preview synchronized with the real pipeline, immediate cancellation across steps (with PTY Ctrl-C `\x03` tracking), and safe retention pruning (protects `current`, filters invalid directory names before `max_keep`, and keeps `:prev` on `docker image prune -f`).

## Quick Start (Windows)

1. Copy the environment template:
   ```cmd
   copy .env.example .env
   ```
   Optional defaults (host, user, port, path, SSH key path, timeouts, retention) can be customized in `.env`. Never commit `.env`.
2. Launch the local server and browser UI:
   ```cmd
   scripts\start.bat
   ```
   The script automatically creates `.venv`, installs dependencies from `requirements.txt`, generates a session token, and opens the tokenized `http://127.0.0.1:8765/?token=...` URL.

## Project Structure

```text
app/
  api/        # FastAPI routes (VPS, profiles, history, project, deploy, ops) & WebSocket logs
  core/       # Settings, constants, logging, secret redactor, security validators
  infra/      # AsyncSSH client, TOFU known_hosts, inspector, native/docker/git/nginx ops, OS adapters
  models/     # Pydantic schemas
  services/   # Deploy orchestrator, dry-run, stack detector, monorepo, packager, templates, history, profiles
  static/     # Offline HTML/CSS/JS local UI
scripts/
  start.bat   # Windows launcher
tests/        # Unit & regression test suite (86 tests)
```

## Testing

```cmd
.venv\Scripts\python.exe -m pytest
```

The test suite covers API/WebSocket auth, TOFU `known_hosts`, concurrency locks, packaging, secret redaction, input validation, stack detection, remote ops, template/dry-run parity, profiles/history/monorepo/OS adapters, and deploy/rollback regressions (86 tests).

## Verification Notes & Limitations

- **Verified environments:** Unit tests (86/86), Docker Linux E2E (`sshd`, TOFU, PTY cancel, `setsid`/`.env`, Nginx reload/rollback, symlink escape blocking, Docker Compose `-p` deploy/redeploy/rollback), and live **AWS EC2 Ubuntu 22.04.5 LTS** (`systemd 249`, auto-install Docker/Nginx/Certbot, Let's Encrypt SSL issuance, and idempotent SSL-preserving redeploy).
- **Not yet live-tested:** RHEL/AlmaLinux/Rocky (`dnf`, `firewalld`, SELinux enforcing) and `/tmp` mounted with `noexec`.
- **Cloudflare Proxy & Certbot HTTP-01:** If Cloudflare Managed Challenge / Bot Fight Mode returns `403` on `/.well-known/acme-challenge/*`, either temporarily switch the DNS record to DNS-only during issuance or add a WAF Skip Rule for that path, and set Cloudflare SSL/TLS mode to **Full (strict)**.
- **Security & Operational Caveats:**
  - Never commit `.env`, `*.pem`, `*.key`, or `data/`.
  - Custom `Install / Build / Start` commands execute directly as shell commands on the target VPS — always review them via **Dry-Run** first. `shlex.quote()` only protects tool-interpolated arguments.
  - Rollback restores code/container images only; destructive database migrations are **not** automatically reverted.
  - When falling back to `pidfile` mode (no `systemd`), rollback switches the `current` symlink without automatically restarting the previous release (the app intentionally does not persist `start_command` to disk).
