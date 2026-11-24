# Xác thực đa nền tảng của Crypto Agent

Agent 0.4.0 dùng chung giao thức Rust, phần ký ML-DSA và định dạng khóa mã hóa;
adapter xác minh hệ điều hành được chọn khi biên dịch.

CI GitHub phát hành gói dùng chung; setup gắn binary vào origin của đơn vị mà
không build lại. Xem [download trên server và chuyển khóa](crypto-agent-setup.md).

| Nền tảng | Xác minh khi đăng ký và mỗi lần ký | Nơi lưu khóa bọc |
| --- | --- | --- |
| Windows | Windows Hello `UserConsentVerifier` | Windows Credential Manager |
| macOS 13+ (Intel/Apple silicon) | `LAContext`, `deviceOwnerAuthentication` | macOS Keychain |
| Linux x86-64 | polkit `auth_self`, không lưu quyền xác thực | Secret Service |

Agent kiểm tra intent trước khi yêu cầu OS xác minh, kiểm tra lại hạn dùng sau
xác minh rồi mới sinh hoặc mở khóa ký. Hủy, từ chối, thiếu dịch vụ và timeout
đều dừng sử dụng khóa. macOS tạo context mới cho mỗi thao tác, tắt tái sử dụng
Touch ID, giới hạn 120 giây rồi invalidate context. Linux dùng kết nối system
bus đang sống làm subject của polkit, kiểm tra action bắt buộc `auth_self`,
từ chối quyền tự động/cache và hủy challenge khi timeout. Ứng dụng không thu
thập mật khẩu đăng nhập của người dùng.

Định dạng khóa AES-GCM và signing intent v2 giữ nguyên. Private key ML-DSA được
mở trong RAM của agent khi ký; OS lưu khóa AES bọc nó. Khóa ký tách biệt với
khóa thiết bị E2EE sẽ triển khai sau.

## Cài Linux

Ubuntu Desktop cung cấp authentication agent và keyring trong phiên đồ họa.
Với Ubuntu tối giản, quản trị viên cài:

```sh
sudo apt-get install polkitd policykit-1-gnome gnome-keyring
```

Chạy authentication agent của desktop trong phiên đồ họa và mở khóa keyring
của user. Từ thư mục ZIP đã giải nén, cài action CPQA một lần:

```sh
sudo bash ./install-linux-policy.sh
bash ./setup.sh
```

Chỉ bước cài policy cần root. Browser, agent và setup chạy bằng user thường.
Policy nằm ở `/usr/share/polkit-1/actions/com.cpqa.crypto-agent.policy`, không
cấp quyền chạy lệnh root. Mọi loại phiên đều yêu cầu xác thực chính user đó.
Không thay bằng `yes`, `auth_admin` hoặc rule lưu quyền xác thực.
`os_verification_setup_required` báo thiếu action;
`os_verification_policy_invalid` báo yêu cầu xác thực đã bị đổi.

WSL2 chạy được kiểm thử build Linux, thư viện native, keyring và polkit.
Browser Windows dùng agent Windows; browser Linux trong WSLg dùng agent Linux.
Phiên đồ họa Linux cần authentication agent và keyring riêng.

## Build và cài macOS

Build trên macOS với Xcode command-line tools và Rust 1.89+. `build.rs` biên
dịch adapter Objective-C nhỏ, liên kết Foundation, LocalAuthentication và
libobjc. Chromium helper và Safari bridge dùng chung adapter. Trước khi ký
gói, `package_agent.py` bổ sung mô tả sử dụng xác thực vào plist của app và
extension. LocalAuthentication chọn Touch ID, Apple Watch hoặc mật khẩu theo
cấu hình máy Mac.

Làm theo [hướng dẫn setup](crypto-agent-setup.md) để cài bundle và bật extension.
Gói Safari ad hoc hiện dùng cho thử cục bộ; phát hành doanh nghiệp dùng quy
trình ký của tổ chức.

## Kiểm tra tự động

Chạy từ root repository trên OS đích:

```sh
cargo test --locked --manifest-path src/crypto_agent/Cargo.toml --all-targets
python src/crypto_agent/test_os_keyring.py
```

Test credential dùng khóa giả. Linux chạy HOME tạm, D-Bus riêng và GNOME
Keyring riêng. macOS tạo keychain tạm rồi khôi phục default/search list cũ.
Windows chỉ tạo và xóa credential test có tên ngẫu nhiên. Chạy test credential
Windows trong ngữ cảnh user thường có quyền dùng Credential Manager.

Linux kiểm tra thêm action qua polkit thật:

```sh
cargo test --locked --manifest-path src/crypto_agent/Cargo.toml --lib installed_polkit_requires_a_fresh_challenge -- --ignored
```

Sau khi build ZIP cho từng nền tảng:

```sh
python src/crypto_agent/src/test/test_packaged_agent.py <artifact-directory> <platform-target>
```

`crypto-agent-checks.yml` chạy Windows, Linux, Mac Intel và Mac Apple silicon:
build/test adapter, kho credential thật, liên kết Safari bridge trên Mac và
test quyền chuyển tiếp thông điệp browser. Workflow bộ cài cũng chạy test nền
tảng trước khi đóng gói, sau đó kiểm tra ML-DSA upstream thật và Native Messaging
trong gói.

Nghiệm thu tương tác bằng **Security Keys → Check Crypto Agent → Register
signing device**, rồi upload file có ký. Chấp nhận một hộp thoại OS, hủy lần
kế tiếp và lặp lại thao tác để kiểm tra OS hỏi xác thực mới. Lần hủy không được
đăng ký thiết bị hoặc nộp chữ ký. Đưa Chrome/Edge lên trước khi dùng Windows Hello.

## Tài liệu API chính thức

- [Apple: deviceOwnerAuthentication](https://developer.apple.com/documentation/localauthentication/lapolicy/deviceownerauthentication)
- [Apple: LAContext](https://developer.apple.com/documentation/localauthentication/lacontext)
- [Apple: thời gian tái sử dụng xác thực](https://developer.apple.com/documentation/localauthentication/lacontext/touchidauthenticationallowablereuseduration)
- [polkit: Authority D-Bus API](https://www.freedesktop.org/software/polkit/docs/latest/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html)
- [polkit: policy và authentication agent](https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html)
