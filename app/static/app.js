(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  let activeJobId = null;
  let activeSocket = null;
  let pendingTofu = null;
  let detectedComposeFile = null;
  let lastPollMs = 0;
  let savedProfiles = [];
  let monorepoResult = null;
  let monorepoDockerfiles = {};

  function setStatus(text, kind = "") {
    const pill = $("global-status");
    pill.textContent = text;
    pill.className = "status-pill" + (kind ? ` ${kind}` : "");
  }

  function appendLog(level, step, message, timestamp = "") {
    const box = $("log-console");
    const line = document.createElement("div");
    line.className = `log-line ${level || "INFO"}`;
    const ts = timestamp ? `[${timestamp.slice(11, 19)}] ` : "";
    const stepTag = step ? `[${step}] ` : "";
    line.textContent = `${ts}${level || "INFO"} ${stepTag}${message}`;
    box.appendChild(line);
    box.scrollTop = box.scrollHeight;
  }

  function renderSteps(steps) {
    const container = $("steps-bar");
    container.innerHTML = "";
    (steps || []).forEach((s) => {
      const card = document.createElement("div");
      card.className = `step-card ${s.status}`;
      card.title = s.detail || "";
      card.textContent = `${s.status}: ${s.label}`;
      container.appendChild(card);
    });
  }

  async function apiFetch(url, options = {}) {
    const resp = await fetch(url, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || `HTTP ${resp.status}`);
    }
    return data;
  }

  function getCheckedVal(name) {
    return document.querySelector(`input[name="${name}"]:checked`).value;
  }

  function readVpsConfig() {
    const keyMode = getCheckedVal("key-mode");
    const cfg = {
      vps_host: $("vps-host").value.trim(),
      vps_user: $("vps-user").value.trim(),
      vps_port: Number($("vps-port").value || 22),
      vps_path: $("vps-path").value.trim(),
    };
    if (keyMode === "path") {
      cfg.ssh_key_path = $("ssh-key-path").value.trim() || null;
      cfg.ssh_passphrase = $("ssh-passphrase").value || null;
      cfg.sudo_password = $("sudo-password").value || null;
    } else {
      cfg.ssh_key_content = $("ssh-key-content").value || null;
      cfg.ssh_passphrase = $("ssh-passphrase-alt").value || null;
      cfg.sudo_password = $("sudo-password-alt").value || null;
    }
    return cfg;
  }

  function readDeployConfig() {
    const sharedItems = $("shared-items").value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const generateTemplates = $("generate-docker-templates").checked;
    return {
      source_type: getCheckedVal("source-type"),
      local_path: $("local-path").value.trim(),
      git_repo_url: $("git-repo-url").value.trim() || null,
      git_branch: $("git-branch").value.trim() || "main",
      git_token: $("git-token").value || null,
      git_deploy_key_content: $("git-deploy-key").value || null,
      deploy_mode: getCheckedVal("deploy-mode"),
      stack_id: $("stack-id").value,
      service_name: $("service-name").value.trim() || "app",
      compose_file: $("compose-file").value.trim() || detectedComposeFile || null,
      install_command: $("install-cmd").value,
      build_command: $("build-cmd").value,
      start_command: $("start-cmd").value,
      app_port: Number($("app-port").value || 8000),
      healthcheck_path: $("healthcheck-path").value.trim() || "/",
      healthcheck_enabled: $("healthcheck-enabled").checked,
      env_content: $("env-content").value,
      shared_items: sharedItems,
      auto_install_docker: $("auto-install-docker").checked,
      generate_docker_templates: generateTemplates,
      custom_dockerfile: generateTemplates ? ($("custom-dockerfile").value || null) : null,
      custom_compose: generateTemplates ? ($("custom-compose").value || null) : null,
      extra_dockerfiles: generateTemplates ? monorepoDockerfiles : {},
      nginx_enabled: $("nginx-enabled").checked,
      domain: $("domain").value.trim() || null,
      ssl_enabled: $("ssl-enabled").checked,
      ssl_email: $("ssl-email").value.trim() || null,
      prune_enabled: $("prune-enabled").checked,
      prune_docker_images: $("prune-docker-images").checked,
      local_build_enabled: $("local-build-enabled").checked,
      local_build_output_dir: $("local-build-output-dir").value.trim() || null,
    };
  }

  function syncKeyModeUI() {
    const isPath = getCheckedVal("key-mode") === "path";
    $("key-path-group").classList.toggle("hidden", !isPath);
    $("key-content-group").classList.toggle("hidden", isPath);
  }

  function syncSourceUI() {
    const isLocal = getCheckedVal("source-type") === "local";
    $("source-local-group").classList.toggle("hidden", !isLocal);
    $("source-git-group").classList.toggle("hidden", isLocal);
  }

  function syncDeployModeUI() {
    const isDocker = getCheckedVal("deploy-mode") === "docker";
    $("docker-options-group").classList.toggle("hidden", !isDocker);
    const stackId = $("stack-id").value;
    if (isDocker && (stackId === "static" || stackId === "vite_spa") && Number($("app-port").value) === 80) {
      $("app-port").value = 8080;
      appendLog("INFO", "ui", "Đã tự đổi App Port sang 8080 cho Docker static/SPA để tránh đụng port 80 của Nginx.");
    }
  }

  function renderVpsResult(res) {
    const panel = $("vps-result");
    const tofuBox = $("tofu-box");
    panel.classList.remove("hidden");
    tofuBox.classList.add("hidden");
    pendingTofu = null;

    if (res.tofu_required && res.host_fingerprint) {
      pendingTofu = {
        host: res.host_fingerprint.host,
        port: res.host_fingerprint.port,
        expected_fingerprint: res.host_fingerprint.fingerprint_sha256,
      };
      $("tofu-title").textContent = "Kết nối lần đầu — Xác nhận SSH Host Key (TOFU)";
      $("tofu-message").textContent = res.host_fingerprint.message;
      $("tofu-fingerprint").textContent = `${res.host_fingerprint.key_type}  ${res.host_fingerprint.fingerprint_sha256}`;
      $("btn-trust-host").classList.remove("hidden");
      tofuBox.classList.remove("hidden");
      panel.innerHTML = `<span class="badge warn">TOFU required</span>`;
      setStatus("Chờ xác nhận Host Key", "running");
      return;
    }

    if (res.host_key_mismatch && res.host_fingerprint) {
      $("tofu-title").textContent = "CẢNH BÁO: Host Key không khớp (nguy cơ MITM)!";
      $("tofu-message").textContent = res.host_fingerprint.message;
      $("tofu-fingerprint").textContent = res.host_fingerprint.fingerprint_sha256;
      $("btn-trust-host").classList.add("hidden");
      tofuBox.classList.remove("hidden");
      panel.innerHTML = `<span class="badge err">HOST KEY MISMATCH</span>`;
      setStatus("Bị chặn (Mismatch)", "error");
      return;
    }

    if (!res.connected) {
      panel.innerHTML = "";
      const errBadge = document.createElement("span");
      errBadge.className = "badge err";
      errBadge.textContent = res.error || "Connection failed";
      panel.appendChild(errBadge);
      setStatus("Lỗi kết nối", "error");
      return;
    }

    const badges = [
      { label: res.os_pretty_name || res.os_id, cls: res.os_supported ? "ok" : "warn" },
      { label: `CPU: ${res.cpu_cores}`, cls: "" },
      { label: `RAM: ${res.ram_total_mb}MB (free ${res.ram_available_mb}MB)`, cls: res.ram_total_mb <= 2048 ? "warn" : "ok" },
      { label: `Swap: ${res.swap_total_mb}MB`, cls: res.swap_total_mb < 1024 && res.ram_total_mb <= 2048 ? "warn" : "" },
      { label: `Disk free: ${res.disk_free_mb}MB`, cls: res.disk_free_mb < 2048 ? "warn" : "ok" },
      { label: `Docker: ${res.tools.docker ? "OK" : "Missing"}`, cls: res.tools.docker ? "ok" : "warn" },
      { label: `Nginx: ${res.tools.nginx ? "OK" : "Missing"}`, cls: res.tools.nginx ? "ok" : "" },
      { label: `ufw: ${res.ufw.installed ? (res.ufw.active ? "Active" : "Inactive") : "Not installed"}`, cls: res.ufw.active && (!res.ufw.allows_80 || !res.ufw.allows_443) ? "warn" : "" },
      { label: `Path writable: ${res.path_writable ? "Yes" : "No"}`, cls: res.path_writable ? "ok" : "warn" },
    ];

    panel.innerHTML = "";
    const row = document.createElement("div");
    row.className = "badge-row";
    badges.forEach((b) => {
      const span = document.createElement("span");
      span.className = `badge ${b.cls}`;
      span.textContent = b.label;
      row.appendChild(span);
    });
    panel.appendChild(row);

    if (res.warnings && res.warnings.length) {
      const ul = document.createElement("ul");
      ul.className = "warn-list";
      res.warnings.forEach((w) => {
        const li = document.createElement("li");
        li.textContent = w;
        ul.appendChild(li);
      });
      panel.appendChild(ul);
    }
    setStatus("Kết nối VPS thành công", "ok");
  }

  async function testConnection() {
    setStatus("Đang kiểm tra VPS...", "running");
    try {
      const res = await apiFetch("/api/vps/test-connection", {
        method: "POST",
        body: JSON.stringify(readVpsConfig()),
      });
      renderVpsResult(res);
    } catch (err) {
      appendLog("ERROR", "vps", err.message);
      setStatus("Lỗi kiểm tra", "error");
    }
  }

  async function trustHost() {
    if (!pendingTofu) return;
    try {
      await apiFetch("/api/vps/trust-host", {
        method: "POST",
        body: JSON.stringify(pendingTofu),
      });
      appendLog("SUCCESS", "tofu", `Đã lưu host key ${pendingTofu.expected_fingerprint}. Đang kiểm tra lại...`);
      await testConnection();
    } catch (err) {
      appendLog("ERROR", "tofu", err.message);
    }
  }

  async function browseFolder() {
    $("folder-hint").textContent = "Đang mở hộp thoại chọn thư mục trên Windows...";
    try {
      const res = await apiFetch("/api/project/pick-folder", { method: "POST" });
      if (res.selected && res.path) {
        $("local-path").value = res.path;
        $("folder-hint").textContent = `Đã chọn: ${res.path}`;
      } else {
        $("folder-hint").textContent = res.message || "Chưa chọn thư mục.";
      }
    } catch (err) {
      $("folder-hint").textContent = err.message;
    }
  }

  async function scanProject() {
    const localPath = $("local-path").value.trim();
    if (!localPath) {
      appendLog("WARN", "scan", "Vui lòng nhập hoặc chọn thư mục dự án trước.");
      return;
    }
    try {
      const info = await apiFetch("/api/project/scan", {
        method: "POST",
        body: JSON.stringify({ local_path: localPath }),
      });
      $("stack-id").value = info.stack_id;
      $("install-cmd").value = info.install_command || "";
      $("build-cmd").value = info.build_command || "";
      $("start-cmd").value = info.start_command || "";
      $("app-port").value = info.app_port || 8000;
      $("healthcheck-path").value = info.healthcheck_path || "/";
      $("shared-items").value = (info.shared_items || []).join(", ");
      detectedComposeFile = info.compose_file || null;
      $("compose-file").value = info.compose_file || "";

      const modeRadio = document.querySelector(`input[name="deploy-mode"][value="${info.recommended_mode}"]`);
      if (modeRadio) modeRadio.checked = true;
      syncDeployModeUI();

      const banner = $("stack-banner");
      banner.classList.remove("hidden");
      banner.innerHTML = "";
      const title = document.createElement("strong");
      title.textContent = `Nhận diện: ${info.stack_label} (${info.recommended_mode.toUpperCase()})`;
      banner.appendChild(title);
      if (info.markers_found && info.markers_found.length) {
        const markers = document.createElement("div");
        markers.className = "hint";
        markers.textContent = `Dấu hiệu: ${info.markers_found.join(", ")}`;
        banner.appendChild(markers);
      }
      if (info.notes && info.notes.length) {
        const ul = document.createElement("ul");
        ul.className = "warn-list";
        info.notes.forEach((n) => {
          const li = document.createElement("li");
          li.textContent = n;
          ul.appendChild(li);
        });
        banner.appendChild(ul);
      }
      appendLog("INFO", "scan", `Detected stack: ${info.stack_label}`);
    } catch (err) {
      appendLog("ERROR", "scan", err.message);
    }
  }

  async function previewTemplates() {
    try {
      const cfg = readDeployConfig();
      const vps = readVpsConfig();
      const res = await apiFetch("/api/ops/preview-templates", {
        method: "POST",
        body: JSON.stringify({
          stack_id: cfg.stack_id,
          service_name: cfg.service_name,
          app_port: cfg.app_port,
          vps_path: vps.vps_path || "/var/www/app",
          vps_user: vps.vps_user || "ubuntu",
          build_command: cfg.build_command,
          start_command: cfg.start_command,
          shared_items: cfg.shared_items,
          domain: cfg.domain,
          is_static: (cfg.deploy_mode !== "docker") && (cfg.stack_id === "static" || cfg.stack_id === "vite_spa"),
        }),
      });
      monorepoDockerfiles = {};
      $("custom-dockerfile").value = res.dockerfile;
      $("custom-compose").value = res.compose_yaml;
      $("generate-docker-templates").checked = true;
      const details = document.querySelector(".accordion");
      if (details) details.open = true;
      appendLog("INFO", "templates", "Đã sinh mẫu Dockerfile & compose.yaml (bind 127.0.0.1).");
    } catch (err) {
      appendLog("ERROR", "templates", err.message);
    }
  }

  async function runDryRun() {
    try {
      const res = await apiFetch("/api/ops/dry-run", {
        method: "POST",
        body: JSON.stringify({ vps: readVpsConfig(), deploy: readDeployConfig() }),
      });
      const lines = [...res.commands];
      if (res.warnings && res.warnings.length) {
        lines.push("", "--- WARNINGS ---", ...res.warnings.map((w) => `! ${w}`));
      }
      $("dry-run-output").textContent = lines.join("\n");
      $("dry-run-panel").classList.remove("hidden");
    } catch (err) {
      appendLog("ERROR", "dry-run", err.message);
    }
  }

  async function loadReleases() {
    try {
      const res = await apiFetch("/api/ops/releases", {
        method: "POST",
        body: JSON.stringify(readVpsConfig()),
      });
      const select = $("rollback-release-select");
      select.innerHTML = `<option value="">-- Rollback về bản ngay trước current --</option>`;
      (res.releases || []).forEach((rel) => {
        const opt = document.createElement("option");
        opt.value = rel;
        opt.textContent = rel === res.current_release_id ? `${rel} (current)` : rel;
        select.appendChild(opt);
      });
      appendLog("INFO", "releases", `Tìm thấy ${res.releases.length} release(s) trên VPS.`);
    } catch (err) {
      appendLog("ERROR", "releases", err.message);
    }
  }

  async function triggerRollback() {
    const target = $("rollback-release-select").value || null;
    const mode = getCheckedVal("deploy-mode");
    const ok = confirm(
      "Xác nhận Rollback? Lưu ý: thao tác này KHÔNG tự hoàn tác các destructive DB migration."
    );
    if (!ok) return;
    try {
      const res = await apiFetch("/api/ops/rollback", {
        method: "POST",
        body: JSON.stringify({
          vps: readVpsConfig(),
          target_release_id: target,
          mode,
          service_name: $("service-name").value.trim() || "app",
          app_port: Number($("app-port").value || 8000),
          shared_items: $("shared-items").value.split(",").map((s) => s.trim()).filter(Boolean),
        }),
      });
      appendLog("SUCCESS", "rollback", res.message);
      appendLog("WARN", "rollback", res.warning);
    } catch (err) {
      appendLog("ERROR", "rollback", err.message);
    }
  }

  function connectLogSocket(jobId) {
    if (activeSocket) {
      activeSocket.close();
      activeSocket = null;
    }
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws/logs/${jobId}`);
    activeSocket = ws;

    let finishedCleanly = false;
    ws.onmessage = async (event) => {
      const data = JSON.parse(event.data);
      if (data.type === "job_finished") {
        finishedCleanly = true;
        $("btn-deploy").disabled = false;
        $("btn-cancel").disabled = true;
        setStatus(`Hoàn tất: ${data.status}`, data.status === "SUCCESS" ? "ok" : "error");
        await refreshJobStatus(jobId);
        ws.close();
        return;
      }
      appendLog(data.level, data.step, data.message, data.timestamp);
      const now = Date.now();
      if (now - lastPollMs >= 400) {
        lastPollMs = now;
        await refreshJobStatus(jobId);
      }
    };
    ws.onerror = () => appendLog("WARN", "ws", "Mất kết nối WebSocket log.");
    ws.onclose = async () => {
      if (activeSocket === ws) activeSocket = null;
      if (!finishedCleanly && activeJobId === jobId) {
        await refreshJobStatus(jobId);
        $("btn-deploy").disabled = false;
        $("btn-cancel").disabled = true;
        setStatus("Mất kết nối log", "error");
      }
    };
  }

  async function refreshJobStatus(jobId) {
    try {
      const state = await apiFetch(`/api/deploy/${jobId}`);
      renderSteps(state.steps);
    } catch (_) {
      // Ignore transient poll errors.
    }
  }

  async function startDeploy() {
    try {
      $("btn-deploy").disabled = true;
      $("btn-cancel").disabled = false;
      setStatus("Đang deploy...", "running");
      const job = await apiFetch("/api/deploy/start", {
        method: "POST",
        body: JSON.stringify({ vps: readVpsConfig(), deploy: readDeployConfig() }),
      });
      activeJobId = job.job_id;
      renderSteps(job.steps);
      appendLog("INFO", "job", `Started deploy job ${job.job_id} (release ${job.release_id}).`);
      connectLogSocket(job.job_id);
    } catch (err) {
      $("btn-deploy").disabled = false;
      $("btn-cancel").disabled = true;
      setStatus("Deploy bị từ chối", "error");
      appendLog("ERROR", "deploy", err.message);
    }
  }

  async function cancelDeploy() {
    if (!activeJobId) return;
    try {
      await apiFetch(`/api/deploy/${activeJobId}/cancel`, { method: "POST" });
      appendLog("WARN", "cancel", "Đã gửi lệnh hủy tới server.");
    } catch (err) {
      appendLog("ERROR", "cancel", err.message);
    }
  }

  async function loadDefaults() {
    try {
      const defaults = await apiFetch("/api/vps/defaults");
      if (defaults.vps_host) $("vps-host").value = defaults.vps_host;
      if (defaults.vps_user) $("vps-user").value = defaults.vps_user;
      if (defaults.vps_port) $("vps-port").value = defaults.vps_port;
      if (defaults.vps_path) $("vps-path").value = defaults.vps_path;
      if (defaults.ssh_key_path) $("ssh-key-path").value = defaults.ssh_key_path;
    } catch (_) {
      // Ignore missing defaults.
    }
  }

  async function refreshProfiles() {
    try {
      savedProfiles = await apiFetch("/api/profiles");
      const sel = $("profile-select");
      sel.innerHTML = `<option value="">-- Profiles đã lưu (secret qua OS Keyring) --</option>`;
      savedProfiles.forEach((p) => {
        const opt = document.createElement("option");
        opt.value = p.profile_id;
        opt.textContent = `${p.name} (${p.vps_user}@${p.vps_host})`;
        sel.appendChild(opt);
      });
    } catch (_) {
      // Ignore on startup.
    }
  }

  async function loadSelectedProfile() {
    const id = $("profile-select").value;
    const p = savedProfiles.find((item) => item.profile_id === id);
    if (!p) return;
    $("profile-name").value = p.name;
    $("vps-host").value = p.vps_host;
    $("vps-user").value = p.vps_user;
    $("vps-port").value = p.vps_port;
    $("vps-path").value = p.vps_path;
    $("ssh-key-path").value = p.ssh_key_path || "";
    $("service-name").value = p.service_name || "app";
    if (p.domain) $("domain").value = p.domain;
    const secrets = await apiFetch(`/api/profiles/${id}/secrets`).catch(() => null);
    if (secrets && secrets.keyring_available) {
      if (secrets.ssh_passphrase) {
        $("ssh-passphrase").value = secrets.ssh_passphrase;
        $("ssh-passphrase-alt").value = secrets.ssh_passphrase;
      }
      if (secrets.sudo_password) {
        $("sudo-password").value = secrets.sudo_password;
        $("sudo-password-alt").value = secrets.sudo_password;
      }
      if (secrets.git_token) $("git-token").value = secrets.git_token;
    }
    appendLog("INFO", "profile", `Đã nạp profile '${p.name}'.`);
  }

  async function saveProfile() {
    const name = $("profile-name").value.trim();
    if (!name) {
      appendLog("WARN", "profile", "Nhập tên profile trước khi lưu.");
      return;
    }
    const isPath = getCheckedVal("key-mode") === "path";
    const activePassphrase = isPath ? $("ssh-passphrase").value : $("ssh-passphrase-alt").value;
    const activeSudo = isPath ? $("sudo-password").value : $("sudo-password-alt").value;
    try {
      const saved = await apiFetch("/api/profiles", {
        method: "POST",
        body: JSON.stringify({
          profile_id: $("profile-select").value || null,
          name,
          vps_host: $("vps-host").value.trim(),
          vps_user: $("vps-user").value.trim(),
          vps_port: Number($("vps-port").value || 22),
          vps_path: $("vps-path").value.trim(),
          ssh_key_path: $("ssh-key-path").value.trim() || null,
          service_name: $("service-name").value.trim() || "app",
          domain: $("domain").value.trim() || null,
          save_secrets_to_keyring: true,
          ssh_passphrase: activePassphrase || null,
          sudo_password: activeSudo || null,
          git_token: $("git-token").value || null,
        }),
      });
      await refreshProfiles();
      $("profile-select").value = saved.profile_id;
      appendLog("SUCCESS", "profile", `Đã lưu profile '${saved.name}' (secrets chỉ lưu trong OS Keyring).`);
    } catch (err) {
      appendLog("ERROR", "profile", err.message);
    }
  }

  async function deleteProfile() {
    const id = $("profile-select").value;
    if (!id) return;
    try {
      await apiFetch(`/api/profiles/${id}`, { method: "DELETE" });
      await refreshProfiles();
      $("profile-name").value = "";
      appendLog("INFO", "profile", "Đã xóa profile & secrets tương ứng.");
    } catch (err) {
      appendLog("ERROR", "profile", err.message);
    }
  }

  async function scanMonorepo() {
    const localPath = $("local-path").value.trim();
    if (!localPath) {
      appendLog("WARN", "monorepo", "Vui lòng nhập hoặc chọn thư mục trước.");
      return;
    }
    try {
      const res = await apiFetch("/api/project/scan-monorepo", {
        method: "POST",
        body: JSON.stringify({ local_path: localPath }),
      });
      monorepoResult = res;
      const panel = $("monorepo-panel");
      panel.classList.remove("hidden");
      $("monorepo-summary").textContent = res.is_monorepo
        ? `Monorepo: ${res.services.length} services`
        : `Tìm thấy ${res.services.length} service`;
      $("mono-postgres").checked = (res.suggested_addons || []).includes("postgres");
      $("mono-redis").checked = (res.suggested_addons || []).includes("redis");
      const wrap = $("monorepo-services");
      wrap.innerHTML = "";
      res.services.forEach((s) => {
        const badge = document.createElement("span");
        badge.className = "badge ok";
        badge.textContent = `${s.name} (${s.stack.stack_label} :${s.stack.app_port})`;
        wrap.appendChild(badge);
      });
      appendLog("INFO", "monorepo", `Quét monorepo: ${res.services.length} service(s).`);
    } catch (err) {
      appendLog("ERROR", "monorepo", err.message);
    }
  }

  async function generateMonorepoCompose() {
    if (!monorepoResult || !monorepoResult.services.length) return;
    try {
      const res = await apiFetch("/api/ops/monorepo-compose", {
        method: "POST",
        body: JSON.stringify({
          services: monorepoResult.services,
          include_postgres: $("mono-postgres").checked,
          include_redis: $("mono-redis").checked,
          bind_loopback: true,
        }),
      });
      monorepoDockerfiles = res.dockerfiles || {};
      $("custom-dockerfile").value = "";
      $("custom-compose").value = res.compose_yaml;
      $("generate-docker-templates").checked = true;
      const dockerRadio = document.querySelector('input[name="deploy-mode"][value="docker"]');
      if (dockerRadio) dockerRadio.checked = true;
      syncDeployModeUI();
      const details = document.querySelector(".accordion");
      if (details) details.open = true;
      appendLog(
        "SUCCESS",
        "monorepo",
        `Đã sinh compose.yaml đa service và ${Object.keys(monorepoDockerfiles).length} Dockerfile con (bind 127.0.0.1).`
      );
    } catch (err) {
      appendLog("ERROR", "monorepo", err.message);
    }
  }

  async function loadHistory() {
    try {
      const entries = await apiFetch("/api/history");
      const box = $("history-list");
      box.innerHTML = "";
      if (!entries.length) {
        box.innerHTML = `<p class="hint">Chưa có lịch sử deploy nào.</p>`;
        return;
      }
      entries.forEach((item) => {
        const row = document.createElement("div");
        row.className = "history-row";
        const info = document.createElement("div");
        info.textContent = `${item.status} | ${item.vps_host}:${item.vps_path} | release ${item.release_id} | ${item.created_at}`;
        const actions = document.createElement("div");
        actions.className = "btn-group";
        const viewBtn = document.createElement("button");
        viewBtn.type = "button";
        viewBtn.className = "btn btn-outline";
        viewBtn.textContent = "Xem log";
        viewBtn.onclick = async () => {
          const detail = await apiFetch(`/api/history/${item.job_id}`);
          $("log-console").innerHTML = "";
          (detail.logs || []).forEach((l) => appendLog(l.level, l.step, l.message, l.timestamp));
        };
        const delBtn = document.createElement("button");
        delBtn.type = "button";
        delBtn.className = "btn btn-danger";
        delBtn.textContent = "Xóa";
        delBtn.onclick = async () => {
          await apiFetch(`/api/history/${item.job_id}`, { method: "DELETE" });
          await loadHistory();
        };
        actions.appendChild(viewBtn);
        actions.appendChild(delBtn);
        row.appendChild(info);
        row.appendChild(actions);
        box.appendChild(row);
      });
    } catch (err) {
      appendLog("ERROR", "history", err.message);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll('input[name="key-mode"]').forEach((el) => el.addEventListener("change", syncKeyModeUI));
    document.querySelectorAll('input[name="source-type"]').forEach((el) => el.addEventListener("change", syncSourceUI));
    document.querySelectorAll('input[name="deploy-mode"]').forEach((el) => el.addEventListener("change", syncDeployModeUI));
    $("btn-test-conn").addEventListener("click", testConnection);
    $("btn-trust-host").addEventListener("click", trustHost);
    $("btn-load-profile").addEventListener("click", loadSelectedProfile);
    $("btn-save-profile").addEventListener("click", saveProfile);
    $("btn-delete-profile").addEventListener("click", deleteProfile);
    $("btn-browse-folder").addEventListener("click", browseFolder);
    $("btn-scan-project").addEventListener("click", scanProject);
    $("btn-scan-monorepo").addEventListener("click", scanMonorepo);
    $("btn-gen-monorepo").addEventListener("click", generateMonorepoCompose);
    $("btn-preview-templates").addEventListener("click", previewTemplates);
    $("btn-dry-run").addEventListener("click", runDryRun);
    $("btn-close-dryrun").addEventListener("click", () => $("dry-run-panel").classList.add("hidden"));
    $("btn-load-releases").addEventListener("click", loadReleases);
    $("btn-rollback").addEventListener("click", triggerRollback);
    $("btn-load-history").addEventListener("click", loadHistory);
    $("btn-deploy").addEventListener("click", startDeploy);
    $("btn-cancel").addEventListener("click", cancelDeploy);
    $("btn-clear-log").addEventListener("click", () => { $("log-console").innerHTML = ""; });
    $("btn-copy-log").addEventListener("click", async () => {
      await navigator.clipboard.writeText($("log-console").innerText).catch(() => {});
      appendLog("INFO", "ui", "Đã copy log vào clipboard.");
    });

    if (location.search.includes("token=")) {
      history.replaceState({}, document.title, location.pathname);
    }

    syncKeyModeUI();
    syncSourceUI();
    syncDeployModeUI();
    loadDefaults();
    refreshProfiles();
    loadHistory();
  });
})();
