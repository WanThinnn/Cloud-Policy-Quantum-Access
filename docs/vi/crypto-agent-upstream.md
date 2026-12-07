# Chuẩn bị thư viện native cho Crypto Agent

Chạy các lệnh từ thư mục gốc CPQA bằng Python 3.10 trở lên. Windows và
Linux dùng gói x86-64. macOS hỗ trợ Intel và Apple silicon. Chạy công cụ
trong shell native của kiến trúc cần đóng gói.

```sh
# Tải release mới nhất đã phát hành
python src/crypto_agent/prepare_upstream.py

# Chốt phiên bản release để có thể đóng gói lại
python src/crypto_agent/prepare_upstream.py --ref v6.0.0 --output-dir src/crypto_agent/target/upstream/pinned

# Build mã nguồn gốc bằng Makefile và công cụ đóng gói của upstream
python src/crypto_agent/prepare_upstream.py --source source --ref v6.0.0 --jobs 4 --output-dir src/crypto_agent/target/upstream/from-source
```

Khi build source và bỏ `--ref`, script lấy nhánh mặc định của upstream.
Dùng Git commit nếu cần chốt chính xác revision. Cài toolchain theo README
upstream. Trên Windows, chạy từ x64 Native Tools prompt có GNU Make và các
dependency upstream. Chế độ release xác minh SHA-256 của archive theo GitHub
trước khi giải nén. Khi triển khai có kiểm soát, chốt release và lưu lại hash.

Đầu ra mặc định nằm ở `src/crypto_agent/target/upstream/<platform>-<arch>`.
Thư mục đích phải là thư mục mới. Gói chứa shared library theo hệ điều hành,
DLL bridge đúng phiên bản trên Windows (`libcircl_ffi.dll` hoặc `libcpabe_tkn20.dll` cũ), thông báo giấy phép upstream và
`upstream-manifest.json`. Manifest ghi release tag hoặc Git commit đã resolve,
SHA-256 của archive, hệ điều hành và hash từng thư viện runtime. Đặt các
thư viện runtime cạnh executable của agent để FFI loader tìm thấy. Windows
cần thêm MSVC runtime. Lệnh này chuẩn bị gói thư viện. Đăng ký với trình
duyệt và cài executable của agent là các bước riêng.

## Lấy SDK beta từ artifact Actions

Tại upstream **Release Library** (`release.yml`), chạy thủ công với
`version_file=VERSION-DEV` và chờ toàn bộ run thành công. Sao chép ID dạng số
trong URL `.../actions/runs/<run-id>`.

Tại CPQA **Build and release Crypto Agent**, chọn **Run workflow**, để trống
`upstream_tag` và điền ID đó vào `sdk_run_id`. Gói được dùng là native SDK,
không phải artifact Vault, npm hay Python wheel. Cả bốn nền tảng native phải có
trong cùng run. Chạy CPQA thủ công chỉ tải installer lên Artifacts, không tạo
GitHub Release.

Tạo repository secret `UPSTREAM_ACTIONS_TOKEN` với quyền đọc Actions và Contents
của `WanThinnn/Hybrid-PQ-CP-ABE`. Tải artifact khác repository cần token có quyền
trên repository nguồn; xem
[hướng dẫn artifact của GitHub](https://github.com/actions/download-artifact#download-artifacts-from-other-workflow-runs-or-repositories).
Không nhập token vào ô input của workflow.

`upstream_artifacts.py` chốt commit, VERSION-DEV cùng ID và digest của từng
artifact trước khi chạy matrix. Mỗi nền tảng kiểm tra lại lựa chọn đó, digest
artifact, `SHA256SUMS.txt` bên trong và SDK `VERSION`. Artifact thiếu, hết hạn
hoặc thay đổi sẽ báo lỗi, không tự chuyển sang release. Manifest runtime giữ
thông tin nguồn này. Bỏ trống `sdk_run_id` thì vẫn dùng chế độ release.

[Mã nguồn và yêu cầu build](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE-Library)
· [Release v6.0.0](https://github.com/WanThinnn/Hybrid-PQ-CP-ABE-Library/releases/tag/v6.0.0)
