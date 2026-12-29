# Binary assets — CI tự khôi phục, không cần git push tay

Connector GitHub của Muse chỉ push file UTF-8, nên binary không nằm trực tiếp
trong repo. Từ 2026-12-29 CI tự khôi phục đủ trước khi build
(`ci/restore-binaries.ps1`, workflow `.github/workflows/release.yml`):

- **Font (BeVietnamPro Regular/Bold, DejaVuSans, DejaVuSansMono), 7 component
  ActiveX `.ui`, `core/typeinfo_336.bin`, `core/linguist_336.bin`**:
  base64 trong `ci/binaries/*.b64` + `ci/binaries/manifest.json`
  (đường dẫn đích, kích thước, SHA-256). Script giải mã rồi kiểm SHA-256.
  BeVietnamPro Medium/SemiBold không dùng trong code nên không đóng.
- **4 jar** (jackcess, commons-lang3, commons-logging, gson): tải Maven
  Central đúng version, kiểm SHA-256 ghim trong script.
- **Python embeddable + Temurin JRE**: BUILD-EXE.ps1 tự tải + kiểm SHA như cũ.

Clone mới muốn build tay: chạy `ci\restore-binaries.ps1` một lần rồi
`BUILD-EXE.bat`. File binary giải mã đã nằm trong `.gitignore`, không commit
ngược lên. Thêm/thay binary: cập nhật file `.b64` + manifest (SHA-256 mới).
