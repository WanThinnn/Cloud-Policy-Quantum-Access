# Cài đặt Crypto Agent

## Bật download trên server CPQA

Đặt `NATIVE_SIGNING_ENABLED=true` trong `.env` triển khai. Origin lấy từ
`CRYPTO_AGENT_ORIGIN`; nếu trống thì dùng `WEBAUTHN_ORIGIN`. Mặc định thử nghiệm
là `https://cloudsafe.cyberfortress.local`. Dùng HTTPS origin chuẩn, không có
path hoặc dấu `/` cuối, không ghi port mặc định 443.

Server dùng GitHub Release được pin, không cần build Rust tại máy triển khai:

```dotenv
NATIVE_SIGNING_ENABLED=true
NATIVE_SIGNING_REQUIRED=false
CRYPTO_AGENT_GITHUB_REPOSITORY=WanThinnn/Cloud-Policy-Quantum-Access
CRYPTO_AGENT_RELEASE_TAG=crypto-agent-v0.4.0
CRYPTO_AGENT_ORIGIN=
```

Áp dụng Django migration và nạp lại web worker sau khi cập nhật server. Release
đầu tiên cần được CI của repository phát hành trước. Trang Security Keys đọc
catalog đã xác minh và tải bộ cài build sẵn. Server kiểm tra digest GitHub asset,
digest catalog, SHA-256 và kích thước bộ cài trước khi trả file. Metadata cache
một giờ; lỗi tải được thử lại sau một phút. Release public không cần GitHub token.

Nếu `CRYPTO_AGENT_PACKAGE_DIR` có `manifest.json` local thì catalog đó được ưu
tiên để hỗ trợ phân phối offline/do operator quản lý. Chủ động bỏ override này
khi chuyển sang GitHub; CPQA không tự thay catalog local của operator.

## Cài trên thiết bị

1. Đăng nhập và mở **Security Keys**. Thanh agent gọn gợi ý OS; chọn nền tảng
   khác khi cần rồi bấm **Download**.
2. Giải nén toàn bộ ZIP. Mở **Setup & version**, chạy lệnh dành cho domain của
   đơn vị. Binary GitHub dùng chung cho các domain; setup ghi origin chính xác
   vào cấu hình cục bộ.
3. Linux cần chạy `sudo bash ./install-linux-policy.sh` một lần trước. Chạy
   setup thường và browser bằng user, không dùng sudo.
4. Bật extension, quay lại CPQA và bấm **Check agent**.

Ví dụ cho domain của đơn vị:

```powershell
powershell -NoProfile -File .\setup.ps1 -Origin https://files.company.example
```

```sh
bash ./setup.sh --origin https://files.company.example
```

Windows/Linux lưu binding cạnh runtime đã cài. macOS lưu ở
`~/Library/Application Support/CPQA/Crypto Agent/site.json`, ngoài app bundle
đã ký. Extension dùng chung chuyển tiếp HTTPS request với caller origin do
browser cung cấp. Native agent từ chối origin khác binding đã cài trước khi
load crypto hoặc yêu cầu OS xác minh. Trang web không chọn được caller origin.

### Extension browser

Chrome/Edge/Brave/Chromium: mở Extensions, bật **Developer mode**, chọn **Load
unpacked** rồi chọn thư mục `extension` đã cài mà setup in ra. Dùng thư mục đã
cài, không dùng thư mục ZIP vừa giải nén. Browser được quản lý cần chính sách
extension và Native Messaging của tổ chức.

Safari: setup cài app vào `~/Applications` và mở một lần. Trong developer
settings bật unsigned extensions, sau đó bật CPQA và cấp quyền cho site CPQA
của mình. Gói ad hoc đi kèm dùng thử cục bộ; phát hành tổ chức dùng quy trình
ký phần mềm của đơn vị.

## Một khóa ký đang hoạt động

Khóa active trên server quyết định phương thức ký giữa các hồ sơ browser.
Khóa agent hiện có không dẫn đến tạo thêm khóa ký bằng passkey. Passkey đăng
nhập là thành phần riêng với khóa ký tài liệu.

Với khóa ký trong browser, **Switch to Crypto Agent** có hai lựa chọn:

- **Create a new key in agent (khuyên dùng):** agent sinh khóa mới. Chỉ khi
  proof và cấp chứng thư thành công, transaction mới retire khóa cũ và kích
  hoạt khóa mới. Public history được giữ.
- **Keep my existing key:** mở bằng passkey/recovery rồi gửi nguyên private
  key qua Native Messaging cục bộ. Agent kiểm tra cặp khóa, yêu cầu OS xác
  minh và lưu khóa mã hóa. Backend chỉ nhận public proof; giữ nguyên key ID,
  chứng thư và recovery blob mã hóa. Browser xóa các buffer ký do nó quản lý
  sau thao tác.

Khóa native mới giữ private material ngoài browser. Lựa chọn giữ khóa bảo toàn
lịch sử từng dùng khóa trong browser. Cả hai không xóa public record cần để
kiểm chứng chữ ký cũ. Khóa retired/revoked không ký upload mới qua CPQA.
Migration `0034` giữ khóa active cũ nhất khi dọn bản trùng và retire các public
record active còn lại.

Mỗi lần đăng ký, chuyển khóa và ký đều cần OS xác minh: Windows Hello,
LocalAuthentication trên macOS hoặc polkit trên Linux. Linux cần authentication
agent của desktop và Secret Service keyring đã mở khóa. Xem
[xác thực nền tảng](crypto-agent-platform-authentication.md).

## Build và phát hành một lần trên GitHub

Workflow **Build and release Crypto Agent** build Windows x64, Linux x64,
Mac Intel và Mac Apple silicon; chạy test nền tảng/package rồi phát hành đủ
bốn ZIP cùng `crypto-agent-manifest.json` và `SHA256SUMS`.

Push tag khớp version trong `Cargo.toml` của agent (`crypto-agent-v0.4.0`),
hoặc chạy workflow thủ công với `publish=true`. Có thể pin SDK qua
`upstream_tag`; nếu bỏ trống, CI resolve một release chung cho mọi runner.
Không cần nhập domain. Chỉ publish khi mọi nền tảng thành công; không ghi đè
release đã có. `--latest=false` tách kênh agent với release ứng dụng.

Developer vẫn có thể [build từ upstream source](crypto-agent-upstream.md).
