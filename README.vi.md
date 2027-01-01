# Auto Deploy VPS (Local Web UI)

[English](README.md) | **Tiếng Việt**

Công cụ triển khai ứng dụng/web từ máy Windows lên VPS Linux sử dụng **FastAPI + AsyncSSH + Web UI thuần** (lưu local, không dùng CDN ngoài). Hỗ trợ cả chế độ **Native** (`releases/` + `shared/` + `current`) và **Docker** (Compose / Dockerfile / tự sinh template / Monorepo) qua SSH với xác minh host key TOFU, stream log đã che secrets, Nginx + Certbot SSL và rollback.

## Tính năng chính

### Bảo mật & Giao diện Local
- **Web UI chỉ bind loopback:** Lắng nghe trên `127.0.0.1`, sinh random session token mỗi lần chạy, kiểm tra `Host` / `Origin` trên cả HTTP API và WebSocket.
- **Xác minh SSH Host Key (TOFU):** Lưu fingerprint SHA-256 vào file `data/known_hosts` riêng, chặn kết nối khi host key chưa tin cậy hoặc bị thay đổi (không bao giờ dùng `known_hosts=None`).
- **Quản lý Profiles & Secrets an toàn:** Thông tin không nhạy cảm lưu tại `data/profiles.json`, secret chỉ lưu trong **OS Keyring**. File `.env` của app ghi vào `shared/.env` với quyền `chmod 600`.
- **Che giấu Secrets theo dòng:** Stream log qua WebSocket dạng line-buffered, che cả bản gốc và URL-encoded nhưng không che quá tay các giá trị cấu hình phổ thông (như `PORT=8000`, `NODE_ENV=prod`, `APP_NAME=myapp`).
- **Ghi file local an toàn (atomic):** Lưu `data/profiles.json` và lịch sử `data/history.json` (giới hạn số lượng) qua `mkstemp` + `os.replace`.

### Pre-flight Inspector & Hệ điều hành hỗ trợ
- **Ubuntu / Debian** (`apt`, `ufw`, `/etc/nginx/sites-available` + `sites-enabled`) và **nhóm RHEL** (`dnf`, `firewalld`, EPEL cho Certbot, `/etc/nginx/conf.d/`).
- Kiểm tra OS, CPU/RAM/Swap (cảnh báo OOM), dung lượng Disk trống, trạng thái `sudo`, quyền ghi `VPS_PATH`, cổng `80`/`443` trên `ufw`/`firewalld` (tách token chính xác), quyền truy cập `docker.sock` của user non-root, **`python3-venv` / `ensurepip`**, và phiên bản các công cụ (`nginx -v`, Docker, Compose, Git, Node, Python, systemd).

### Đóng gói Mã nguồn & Tự nhận diện Stack
- **Local Folder Upload (Windows → Linux):** Nhập đường dẫn hoặc mở hộp thoại native (`tkinter.filedialog` trong subprocess riêng). Hỗ trợ `.deployignore` (có cả rule phủ định `!`), giữ `.env.example`/`.sample`/`.template`, chuẩn hóa `CRLF → LF`, gán quyền POSIX `0755`/`0644`, bỏ qua symlink thoát khỏi thư mục dự án, và stream file tài sản lớn không phải text.
- **Nguồn Git:** Shallow-clone repo `https://` qua `GIT_ASKPASS` tạm thời hoặc `git@`/`ssh://` qua deploy key tạm thời (`BatchMode=yes`), luôn xóa sạch file tạm trong `/tmp` ở `finally` (kèm gợi ý kiểm tra `/tmp noexec` khi lỗi quyền).
- **Tự nhận diện Stack & Monorepo:** Ưu tiên `compose.yaml`/`Dockerfile`, Python (`FastAPI`/`Django`/`Flask`/Generic), Node (`Next.js`/`Vite SPA`/Backend), Static HTML, và Custom. Quét monorepo (`frontend`/`backend`/`api`/`worker`...) để sinh `compose.yaml` hợp nhất (`../../shared/.env`, bind `127.0.0.1`, port `8080:80` cho static/Vite, tùy chọn Postgres/Redis) và upload đầy đủ các Dockerfile con (`extra_dockerfiles`).
- **Build Static Local (tùy chọn):** Chạy lệnh allowlist `npm`/`pnpm`/`yarn` ngay trên Windows (hỗ trợ `local_build_output_dir`) để tránh OOM trên VPS RAM thấp.

### Quy trình Deploy, SSL & Rollback
- **Chế độ Native:** Tự tạo/chown `VPS_PATH` qua `sudo` nếu cần, giữ lại file seed có sẵn trong repo khi symlink `shared/`, ép `chmod 600` cho `.env` seed, chạy app bằng **`systemd`** (`autodeploy-<service>.service` có backup/restore `.autodeploy.bak` khi lỗi) hoặc fallback **`setsid` + `shared/pids/<service>.pid`** (đọc `.env` theo từng dòng, không eval shell nên chịu được khoảng trắng/`&`/`$`). Đổi symlink `current` nguyên tử (atomic) và tự rollback khi startup hoặc healthcheck lỗi.
- **Chế độ Docker:** Tùy chọn tự cài Docker Engine + Compose (tự reconnect SSH sau `usermod -aG docker`), sinh Dockerfile tối ưu (tự đổi `127.0.0.1`/`localhost` → `0.0.0.0`, hỗ trợ `pyproject.toml`-only, `pnpm`/`yarn`, user `appuser` non-root, `shlex.split`/`sh -c` cho `CMD`), cố định `docker compose -p <service_name>` qua các lần redeploy, tách bước build/run Dockerfile (cancel lúc build không làm restart container đang chạy), mount volume `shared/`, tự xóa container lỗi ở lần deploy đầu nếu chưa có `:prev`, và hỗ trợ rollback cả Compose lẫn `:prev`.
- **Nginx & Certbot SSL:** Dùng include snippet riêng (`/etc/nginx/snippets/autodeploy-<domain>.conf`, tự băm SHA-256 nếu domain > 64 ký tự) để bảo toàn block SSL của Certbot khi redeploy. Backup & khôi phục cấu hình nếu `nginx -t` lỗi hoặc bị cancel; tự fallback `nginx -s reload` khi môi trường không chạy `systemd`.
- **Dry-Run, Cancel & Dọn dẹp:** Xem trước lệnh/template đã che secret đồng bộ với pipeline thật, hủy ngay giữa các bước (kèm theo dõi PTY Ctrl-C `\x03`), dọn release cũ (bảo vệ `current`, lọc tên thư mục không hợp lệ trước khi cắt `max_keep`) và dọn dangling Docker images (giữ `:prev`).

## Khởi chạy nhanh (Windows)

1. Sao chép cấu hình mẫu:
   ```cmd
   copy .env.example .env
   ```
   Có thể chỉnh sẵn host, user, port, path, đường dẫn SSH key, timeout, số release giữ lại trong `.env`. Không commit `.env`.
2. Khởi chạy server và mở trình duyệt:
   ```cmd
   scripts\start.bat
   ```
   Script tự tạo `.venv`, cài dependencies từ `requirements.txt`, sinh session token và mở URL `http://127.0.0.1:8765/?token=...`.

## Cấu trúc dự án

```text
app/
  api/        # Routes FastAPI (VPS, profiles, history, project, deploy, ops) & WebSocket log
  core/       # Cấu hình, constants, logger, secret redactor, bộ validate bảo mật
  infra/      # AsyncSSH client, TOFU known_hosts, inspector, native/docker/git/nginx ops, OS adapters
  models/     # Pydantic schemas
  services/   # Điều phối deploy, dry-run, nhận diện stack, monorepo, packager, templates, history, profiles
  static/     # Giao diện Web local (HTML/CSS/JS offline)
scripts/
  start.bat   # Script khởi chạy Windows
tests/        # Bộ unit & regression tests (86 tests)
```

## Kiểm thử

```cmd
.venv\Scripts\python.exe -m pytest
```

Bộ test bao gồm xác thực API/WebSocket, TOFU `known_hosts`, lock đồng thời, đóng gói, che secrets, validate đầu vào, nhận diện stack, remote ops, template/dry-run, profiles/history/monorepo/OS adapters và bộ hồi quy deploy/rollback (86 tests).

## Phạm vi đã kiểm chứng & Lưu ý

- **Môi trường đã kiểm chứng:** Unit tests (86/86), E2E trên Linux/Docker (`sshd`, TOFU, PTY cancel, `setsid`/`.env`, Nginx reload/rollback, chặn thoát symlink, Docker Compose `-p` deploy/redeploy/rollback), và VPS thật **AWS EC2 Ubuntu 22.04.5 LTS** (`systemd 249`, tự cài Docker/Nginx/Certbot, cấp SSL Let's Encrypt và redeploy giữ nguyên SSL).
- **Chưa kiểm thử trên VPS thật:** RHEL/AlmaLinux/Rocky (`dnf`, `firewalld`, SELinux enforcing) và `/tmp` mount với cờ `noexec`.
- **Cloudflare Proxy & Certbot HTTP-01:** Nếu Cloudflare Managed Challenge / Bot Fight Mode trả `403` cho `/.well-known/acme-challenge/*`, hãy tạm chuyển sang DNS-only khi cấp cert hoặc thêm WAF Skip Rule cho đường dẫn này, đồng thời đặt SSL/TLS mode là **Full (strict)**.
- **Lưu ý bảo mật & vận hành:**
  - Không commit `.env`, `*.pem`, `*.key`, hay `data/`.
  - Các ô lệnh `Install / Build / Start` được thực thi trực tiếp như lệnh shell trên VPS — hãy xem trước bằng **Dry-Run**. `shlex.quote()` chỉ bảo vệ các tham số do tool ghép vào.
  - Rollback chỉ khôi phục mã nguồn / container image; các destructive database migration **không** tự hoàn tác.
  - Ở chế độ fallback `pidfile` (không có `systemd`), rollback chỉ đổi symlink `current` mà không tự khởi động lại bản cũ (app chủ đích không lưu `start_command` ra ổ đĩa).
