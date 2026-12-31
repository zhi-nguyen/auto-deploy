(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  let activeJobId = null;
  let activeSocket = null;
  let pendingTofu = null;
  let detectedComposeFile = null;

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

  function getKeyMode() {
    return document.querySelector('input[name="key-mode"]:checked').value;
  }

  function getDeployMode() {
    return document.querySelector('input[name="deploy-mode"]:checked').value;
  }

  function readVpsConfig() {
    const keyMode = getKeyMode();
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

  function syncKeyModeUI() {
    const isPath = getKeyMode() === "path";
    $("key-path-group").classList.toggle("hidden", !isPath);
    $("key-content-group").classList.toggle("hidden", isPath);
  }

  function syncDeployModeUI() {
    const isDocker = getDeployMode() === "docker";
    $("compose-file-field").classList.toggle("hidden", !isDocker);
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

  let lastPollMs = 0;

  function connectLogSocket(jobId) {
    if (activeSocket) {
      activeSocket.close();
      activeSocket = null;
    }
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws/logs/${jobId}`);
    activeSocket = ws;

    ws.onmessage = async (event) => {
      const data = JSON.parse(event.data);
      if (data.type === "job_finished") {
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
    ws.onerror = () => {
      appendLog("WARN", "ws", "Mất kết nối WebSocket log.");
    };
  }

  async function refreshJobStatus(jobId) {
    try {
      const state = await apiFetch(`/api/deploy/${jobId}`);
      renderSteps(state.steps);
    } catch (_) {
      // Ignore transient poll errors while streaming.
    }
  }

  async function startDeploy() {
    const sharedItems = $("shared-items").value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const payload = {
      vps: readVpsConfig(),
      deploy: {
        local_path: $("local-path").value.trim(),
        deploy_mode: getDeployMode(),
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
      },
    };

    try {
      $("btn-deploy").disabled = true;
      $("btn-cancel").disabled = false;
      setStatus("Đang deploy...", "running");
      const job = await apiFetch("/api/deploy/start", {
        method: "POST",
        body: JSON.stringify(payload),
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

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll('input[name="key-mode"]').forEach((el) =>
      el.addEventListener("change", syncKeyModeUI)
    );
    document.querySelectorAll('input[name="deploy-mode"]').forEach((el) =>
      el.addEventListener("change", syncDeployModeUI)
    );
    $("btn-test-conn").addEventListener("click", testConnection);
    $("btn-trust-host").addEventListener("click", trustHost);
    $("btn-browse-folder").addEventListener("click", browseFolder);
    $("btn-scan-project").addEventListener("click", scanProject);
    $("btn-deploy").addEventListener("click", startDeploy);
    $("btn-cancel").addEventListener("click", cancelDeploy);
    $("btn-clear-log").addEventListener("click", () => {
      $("log-console").innerHTML = "";
    });
    $("btn-copy-log").addEventListener("click", async () => {
      const text = $("log-console").innerText;
      await navigator.clipboard.writeText(text).catch(() => {});
      appendLog("INFO", "ui", "Đã copy log vào clipboard.");
    });

    // Clean ?token=... from address bar after cookie is issued.
    if (location.search.includes("token=")) {
      history.replaceState({}, document.title, location.pathname);
    }

    syncKeyModeUI();
    syncDeployModeUI();
    loadDefaults();
  });
})();
