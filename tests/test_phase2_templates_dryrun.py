"""Unit tests for Phase 2 validators, template generator, dry-run preview, and ops API."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import AppSettings
from app.core.constants import (
    REDACTED_PLACEHOLDER,
    SESSION_HEADER_NAME,
    STACK_NEXTJS,
    STACK_PYTHON_FASTAPI,
    STACK_VITE_SPA,
)
from app.core.security import (
    SecurityValidationError,
    validate_domain,
    validate_email,
    validate_git_branch,
    validate_git_url,
    validate_release_id,
)
from app.infra.known_hosts import KnownHostsManager
from app.main import create_app
from app.models.connection import VPSConfig
from app.models.job import DeployRequest
from app.models.project import DeployConfig
from app.services.deploy_service import DeployService
from app.services.dry_run import build_dry_run_preview
from app.services.template_gen import (
    generate_compose_yaml,
    generate_dockerfile,
    generate_nginx_proxy_snippet,
    generate_nginx_site_config,
)


def test_phase2_validators() -> None:
    assert validate_domain("App.Example.COM.") == "app.example.com"
    with pytest.raises(SecurityValidationError):
        validate_domain("http://app.example.com")

    assert validate_email("admin@example.com") == "admin@example.com"
    with pytest.raises(SecurityValidationError):
        validate_email("not-an-email")

    assert validate_git_url("https://github.com/user/repo.git").startswith("https://")
    assert validate_git_url("git@github.com:user/repo.git").startswith("git@")
    with pytest.raises(SecurityValidationError):
        validate_git_url("https://user:secret@github.com/user/repo.git")
    with pytest.raises(SecurityValidationError):
        validate_git_url("--upload-pack=evil")

    assert validate_git_branch("release/v1.0") == "release/v1.0"
    with pytest.raises(SecurityValidationError):
        validate_git_branch("../evil")
    with pytest.raises(SecurityValidationError):
        validate_git_branch("branch.lock")

    assert validate_release_id("20261231_170000") == "20261231_170000"
    with pytest.raises(SecurityValidationError):
        validate_release_id("../../etc")


def test_generate_dockerfile_variants() -> None:
    py_df = generate_dockerfile(STACK_PYTHON_FASTAPI, 8000, "", ".venv/bin/uvicorn app.main:app")
    assert "USER appuser" in py_df
    assert "EXPOSE 8000" in py_df
    assert ".venv/bin/" not in py_df

    vite_df = generate_dockerfile(STACK_VITE_SPA, 80, "npm run build", "")
    assert "nginx:1.27-alpine" in vite_df
    assert "COPY --from=builder /app/dist" in vite_df

    next_df = generate_dockerfile(STACK_NEXTJS, 3000, "npm run build", "npm start")
    assert "USER appuser" in next_df
    assert "EXPOSE 3000" in next_df


def test_generate_compose_binds_loopback_for_ufw_safety() -> None:
    yaml_text = generate_compose_yaml("my-api", 8000, [".env", "data", "media"])
    assert '"127.0.0.1:8000:8000"' in yaml_text
    assert "../shared/data:/app/data" in yaml_text
    assert "../shared/media:/app/media" in yaml_text
    assert "env_file:" in yaml_text
    assert "../shared/.env:/app/.env" not in yaml_text


def test_generate_nginx_snippet_and_site() -> None:
    snippet = generate_nginx_proxy_snippet(8000)
    assert "proxy_pass http://127.0.0.1:8000;" in snippet
    site = generate_nginx_site_config("app.example.com", "/etc/nginx/snippets/autodeploy-app.example.com.conf")
    assert "server_name app.example.com;" in site
    assert "include /etc/nginx/snippets/autodeploy-app.example.com.conf;" in site


def test_dry_run_redacts_secrets_and_generates_templates() -> None:
    req = DeployRequest(
        vps=VPSConfig(
            vps_host="203.0.113.10",
            vps_user="ubuntu",
            vps_path="/var/www/myapp",
            ssh_key_path="id_ed25519",
            sudo_password="my-sudo-secret-password",
        ),
        deploy=DeployConfig(
            source_type="git",
            git_repo_url="https://github.com/user/myapp.git",
            git_branch="main",
            git_token="ghp_superSecretTokenValue999",
            deploy_mode="docker",
            stack_id=STACK_PYTHON_FASTAPI,
            service_name="myapp",
            app_port=8000,
            auto_install_docker=True,
            generate_docker_templates=True,
            nginx_enabled=True,
            domain="app.example.com",
            ssl_enabled=True,
            ssl_email="admin@example.com",
            env_content="API_KEY=secret-api-value-12345\n",
        ),
    )
    preview = build_dry_run_preview(req)
    joined = "\n".join(preview.commands)
    assert "ghp_superSecretTokenValue999" not in joined
    assert "my-sudo-secret-password" not in joined
    assert "secret-api-value-12345" not in joined
    assert "Dockerfile" in preview.generated_templates
    assert "compose.yaml" in preview.generated_templates
    assert '"127.0.0.1:8000:8000"' in preview.generated_templates["compose.yaml"]
    assert "certbot --nginx" in joined
    assert "GIT_ASKPASS" in joined


def test_ops_api_endpoints_require_auth_and_return_previews(tmp_path: Path) -> None:
    app = create_app()
    settings = AppSettings(
        app_host="127.0.0.1",
        app_port=8765,
        app_session_token="phase2-token-xyz",
        known_hosts_path=str(tmp_path / "known_hosts"),
    )
    app.state.settings = settings
    app.state.known_hosts = KnownHostsManager(tmp_path / "known_hosts")
    app.state.deploy_service = DeployService(settings, app.state.known_hosts)
    client = TestClient(app, base_url="http://127.0.0.1:8765")

    payload = {
        "stack_id": "python_fastapi",
        "service_name": "demo-api",
        "app_port": 8000,
        "vps_path": "/var/www/demo-api",
        "vps_user": "ubuntu",
        "domain": "demo.example.com",
    }
    assert client.post("/api/ops/preview-templates", json=payload).status_code == 401
    resp = client.post(
        "/api/ops/preview-templates",
        json=payload,
        headers={SESSION_HEADER_NAME: "phase2-token-xyz"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert '"127.0.0.1:8000:8000"' in data["compose_yaml"]
    assert "USER appuser" in data["dockerfile"]
    assert "proxy_pass http://127.0.0.1:8000;" in data["nginx_proxy_snippet"]
    # Sanity check placeholder constant imported cleanly
    assert REDACTED_PLACEHOLDER
