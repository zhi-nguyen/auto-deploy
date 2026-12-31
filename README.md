# Auto Deploy VPS (Local UI — MVP)

Công cụ Auto Deploy app/web lên VPS Linux (Ubuntu/Debian) chạy local từ Windows, sử dụng **FastAPI + AsyncSSH + Web UI thuần (CSS/JS lưu local)**.

## Tính năng chính (Giai đoạn 1 — MVP)
- **Bảo mật Local Web UI:** Bind `127.0.0.1`, sinh random session token mỗi lần chạy, kiểm tra `Host` / `Origin` trên cả HTTP API và WebSocket.
- **SSH Host Key Verification (TOFU):** Lưu fingerprint SHA-256 vào `data/known_hosts` riêng, cảnh báo & chặn khi host key thay đổi (không dùng `known_hosts=None`).
- **Pre-flight Inspector:** Kiểm tra OS (Ubuntu/Debian), quyền ghi `VPS_PATH`, trạng thái `sudo`, CPU/RAM/Disk/**Swap** (cảnh báo OOM), **`ufw`**, và các công cụ đã cài.
- **Local Folder Upload an toàn từ Windows:** Hỗ trợ nhập đường dẫn hoặc mở hộp thoại native (`tkinter.filedialog` trong subprocess riêng), bỏ qua `.deployignore`, chuẩn hóa `CRLF -> LF` và gán quyền POSIX `0755`/`0644` cho script khi nén `.tar.gz`.
- **Tự nhận diện Tech Stack:** Ưu tiên `compose.yaml`/`Dockerfile`, Python (`FastAPI`/`Django`/`Flask`), Node (`Next.js`/`Vite`/`Express`), Static HTML, hoặc lệnh tùy chỉnh.
- **App `.env` Editor & Line-buffered Redactor:** Ghi `.env` với quyền `chmod 600`; che giấu secrets theo từng dòng (bao gồm dạng URL-encoded) khi stream log qua WebSocket.
- **Layout bền vững `releases/` + `shared/` + `current` (Native) & Docker Compose/Dockerfile có sẵn:** Bảo toàn dữ liệu bền vững (`data/`, `media/`, `logs/`, `.env`), concurrency lock theo `(VPS_HOST, VPS_PATH)`, hủy tiến trình từ xa qua PTY/process group và healthcheck cơ bản.

## Khởi chạy nhanh (Windows)
1. Sao chép cấu hình mẫu:
   ```cmd
   copy .env.example .env
   ```
2. Chạy script khởi động (tự tạo `.venv`, cài dependencies, sinh session token và mở trình duyệt):
   ```cmd
   scripts\start.bat
   ```

## Kiểm thử
```cmd
.venv\Scripts\python.exe -m pytest
```

## Bảo mật & Lưu ý
- Không commit `.env`, `*.key`, `*.pem`, hay `data/` lên Git.
- Khi sửa thủ công các lệnh `Install / Build / Start`, bản chất đó là thực thi lệnh shell tùy ý trên VPS — `shlex.quote()` chỉ bảo vệ các tham số đầu vào được tool ghép vào lệnh.
- Rollback code (ở các bản sau) không tự hoàn tác destructive database migration.
