# Vault2FA

Trình xác thực 2FA (TOTP) mã nguồn mở. Token được **mã hoá ngay trên thiết bị**; nơi đồng bộ
(Google Drive, Cloudflare, máy chủ riêng) chỉ giữ một file mã hoá và không bao giờ thấy secret hay mật khẩu.
[English](README.md) · [Tích hợp vào website](docs/integration.md) · [Bảo mật](SECURITY.md)

- **Lấy mã nhanh** (màn hình mặc định): dán `SECRET`, `tên|SECRET` hoặc `otpauth://…` theo từng dòng → mã cập nhật liên tục, tính trên trình duyệt, không lưu, không gửi đi.
- **Mở là dùng**: quét QR hoặc nhập mã thiết lập, không cần tài khoản hay mật khẩu cho tới khi bật sao lưu.
- Tài khoản được mã hoá trên máy; sao lưu mã hoá đầu-cuối qua Google Drive / Cloudflare (bên dưới).
- **Thư viện** `vault2fa` (thư mục `app/core/`) không phụ thuộc framework – dùng để dựng trang tool trên site khác (ví dụ Next.js). Lỗi trả về `code` cố định để tự dịch.

```
┌──────────── App (app/) – iPhone, Android, web, cài lên điện thoại/máy tính ───────────┐
│ core/otp.js   TOTP RFC 6238 (SHA1/256/512, 6–8 số)                                 │
│ core/vault.js file vault mã hoá: PBKDF2-SHA256 600k + AES-256-GCM, salt ngẫu nhiên │
│ core/sync.js  provider = { pull(), push(file, rev) } + merge theo từng token        │
└───────────────┬───────────────────────────────┬───────────────────────────────┘
                │ file mã hoá                   │ file mã hoá
     Google Drive (appDataFolder)      Cloudflare Worker + D1  /  bun server.js
     – không cần server                – worker/index.js (cùng mã cho cả hai)
```

## Chọn cách triển khai

| | Cần gì | Đồng bộ thiết bị mới |
|---|---|---|
| **A. Cloudflare** (khuyên dùng) | Tài khoản Cloudflare miễn phí | Mã ghép nối + mật khẩu vault |
| **B. Google Drive** | Host PWA ở bất kỳ đâu (Cloudflare/GitHub Pages…) + Google OAuth Client ID | Đăng nhập Google + mật khẩu vault |
| **C. Tự host** | Bun + reverse proxy HTTPS | Mã ghép nối + mật khẩu vault |
| Chỉ dùng trên một máy | Bất kỳ static hosting | Xuất/nhập file sao lưu |

A và B dùng chung được: deploy lên Cloudflare, điền thêm `googleClientId` thì người dùng tự chọn Drive hoặc Cloudflare.

### A. Cloudflare Workers (PWA + API đồng bộ trên cùng một Worker)
```bash
npx wrangler login
npx wrangler d1 create vault2fa        # dán database_id vào wrangler.toml
npx wrangler deploy                    # xong: https://vault2fa.<tên>.workers.dev
```
Bảng D1 tự tạo ở request đầu tiên. Chạy thử cục bộ: `npx wrangler dev`.

### B. Google Drive
1. Google Cloud Console → *APIs & Services* → bật **Google Drive API**.
2. *OAuth consent screen*: chọn External, thêm scope `.../auth/drive.appdata` (app chỉ thấy thư mục ẩn của chính nó, không đọc được file khác của người dùng).
3. *Credentials* → *OAuth client ID* → loại **Web application** → *Authorized JavaScript origins* = domain của PWA (ví dụ `https://vault2fa.example.workers.dev`).
4. Dán Client ID vào `app/.env` → `GOOGLE_CLIENT_ID`, rồi `npm run deploy`.

Vault nằm trong `appDataFolder` (ẩn với người dùng trong giao diện Drive).

### C. Tự host
```bash
bun start                          # http://localhost:8787 – PORT, DB_PATH tuỳ chỉnh
TRUST_PROXY=1 bun start            # khi đứng sau reverse proxy (Caddy/Nginx) để rate-limit theo IP thật
```
**Bắt buộc HTTPS** ngoài localhost: WebCrypto, service worker, camera không chạy trên `http://<IP LAN>`.

## Sử dụng
- **Lần đầu**: quét QR hoặc *Nhập mã thiết lập*. Không cần tạo mật khẩu.
- **Sao lưu**: ⚙ → *Sao lưu lên Google Drive* → tạo *mật khẩu sao lưu* (≥ 10 ký tự). Mật khẩu này dùng cho Drive, file sao lưu và (tuỳ chọn) *Yêu cầu mật khẩu khi mở*.
- **Thiết bị mới**: *Khôi phục từ Google Drive* (hoặc ⚙ → *Nhập mã ghép nối*) → nhập mật khẩu sao lưu; tài khoản của máy này được gộp vào.
- Bấm vào tài khoản để sao chép mã. *Lấy mã không lưu*: dán nhiều mã cùng lúc, không lưu gì.
- ⚙ → *Yêu cầu mật khẩu khi mở*: hỏi mật khẩu mỗi lần mở, tự khoá sau 5 phút ẩn app.

## Mở rộng: thêm nơi đồng bộ mới
Viết một object `{ pull() → {file, rev}, push(file, rev) }` trong `app/core/sync.js`, ném `Conflict` khi `rev` cũ.
`syncVault()` lo phần pull → merge → push → retry. Ví dụ có sẵn: `cloudflareProvider`, `driveProvider`.

## Mô hình bảo mật
- Bản sao lưu (Drive, server, file): `{ v:2, kdf:{PBKDF2-SHA256, 600000, salt ngẫu nhiên}, iv, ct }`, mã hoá bằng mật khẩu sao lưu; header được xác thực (AAD), từ chối KDF < 100k vòng.
- Trên máy: mặc định mã hoá bằng khoá AES ngẫu nhiên non-extractable lưu trong IndexedDB (giống Google Authenticator: ai cầm máy đang mở khoá là xem được mã). Bật *Yêu cầu mật khẩu khi mở* thì dùng mật khẩu sao lưu, không giữ khoá nào trên máy.
- Cloudflare/server: mỗi vault có `id` + `token` ngẫu nhiên 256-bit (lưu dạng hash). Lộ mã ghép nối = lộ **bản mã hoá**, vẫn cần mật khẩu sao lưu.
- Google Drive: chỉ xin scope `drive.appdata`.
- **Không có khôi phục mật khẩu.** Quên mật khẩu = mất token. Giữ mã khôi phục của từng dịch vụ.

## Giới hạn đã biết
- Drive không có compare-and-swap: hai thiết bị ghi trong cùng một khoảnh khắc (dưới 1 giây) có thể ghi đè nhau; lần đồng bộ sau tự merge.
- Quyền Google chỉ giữ trong RAM (~1 giờ, mất khi khoá/tải lại). App xin lại khi bạn mở khoá hoặc bấm *Đồng bộ ngay*; đồng bộ nền không bật popup, nên khi hết hạn sẽ hiện nhắc bấm *Đồng bộ ngay*.
- Quét QR cần `BarcodeDetector` (Chrome/Edge/Android). iOS Safari & Firefox: dán URI hoặc nhập tay.
- Chỉ TOTP (không HOTP/Steam). Chưa có đổi mật khẩu vault.

## Phát triển
```bash
bun test     # RFC 6238 vectors, vault crypto, merge, sync loop, Drive (fake API), server/Worker handler
```

## Giấy phép
MIT
