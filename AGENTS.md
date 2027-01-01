# MCGS Recovery Tool — Release, Patch vs Feature, & Rollback Policy

Áp dụng bắt buộc cho mọi thay đổi trong repository này trước khi sửa code, push, hoặc phát hành:

## 1. Phân biệt rõ Vá lỗi vs Thêm tính năng mới (Semantic Versioning)
- **Vá lỗi (`PATCH`: `vX.Y.Z` → `vX.Y.(Z+1)`):**
  - Nhánh Git: `fix/<mo-ta-ngan>` (vd `fix/core-loi-v134`).
  - Chỉ sửa lỗi lõi dịch ngược, bổ sung parser control/driver bị thiếu, sửa crash/F4, sửa báo cáo.
  - **Không** trộn tính năng/UI mới vào nhánh vá lỗi.
- **Thêm tính năng mới (`MINOR`: `vX.Y.Z` → `vX.(Y+1).0`):**
  - Nhánh Git: `feat/<mo-ta-ngan>` (vd `feat/local-driver-folder-v140`).
  - Dành cho tính năng mới hiển thị/tương tác cho người dùng (UI mới, nút mới, luồng mới, cờ CLI mới).
- **Thay đổi phá vỡ tương thích (`MAJOR`: `vX.Y.Z` → `v(X+1).0.0`):**
  - Nhánh Git: `major/<mo-ta-ngan>`. Chỉ dùng khi đổi kiến trúc hoặc định dạng bản quyền không tương thích ngược.

## 2. Luồng Backup & Chống đè code bắt buộc
1. **Khóa điểm lùi trước khi sửa:**
   - Xác nhận `main` sạch (`git status`) và mốc ổn định hiện tại đã có Git tag `vX.Y.Z` trên cả local và `origin`.
   - **Cấm sửa trực tiếp tính năng/vá lỗi lên `main`:** luôn tách nhánh riêng (`fix/...` hoặc `feat/...`) từ `main`.
2. **Chụp SHA-256 Baseline (bắt buộc khi sửa `core/`):**
   - Trước khi chỉnh sửa file trong `core/`, chụp SHA-256 toàn bộ `ObjData.bin`, `WndDevice.bin`, `WndControl.bin`, `WndUser_*.bin`, `Stgy` của bộ backup khách cũ làm mốc đối chiếu.
3. **Nguyên tắc sửa cô lập (Additive-only):**
   - Mọi nhánh mới phải rẽ theo chữ ký/cờ nhị phân chặt, đặt sau nhánh cũ; không sửa đường chạy đã PASS trên các gói cũ.
4. **4 Cửa kiểm chứng trước khi merge `main`:**
   - **Cửa 1 (SHA-256):** 100% file cũ đang pass phải trùng khớp từng byte (0 byte sai lệch ngoài các ca được cải thiện có chủ đích và báo rõ cho PM).
   - **Cửa 2 (Test tự động):** `test_roundtrip.py` (12/12 PASS) + `cargo test --bin mcgs-recovery-tool` (PASS 100%).
   - **Cửa 3 (Diff audit):** Soi `git diff` xác nhận đúng phạm vi (`fix` không lẫn `feat`, không đụng file ngoài phạm vi).
   - **Cửa 4 (F4/F7 thật):** Mở kiểm chứng bằng McgsPro trên các ca lõi mới sửa (khi sửa `core/`).
5. **Push & Phát hành có điểm lùi (chỉ chạy sau khi PM duyệt):**
   - Chỉ merge vào `main`, cập nhật `Cargo.toml`, gắn tag `vX.Y.Z` và push sau khi báo cáo đủ 4 cửa cho PM và được PM duyệt.
   - **Không bao giờ xóa bản release cũ** trên `bapp234/mcgs-recovery-tool-releases`.
   - Đường lùi tức thì:
     - **Code/Local:** `git checkout vX.Y.Z` (hoặc `git revert` commit merge trên `main`).
     - **Online (`update.json`):** chạy `.\scripts\rollback-release.ps1 -TargetVersion "<X.Y.Z>"` để trỏ ngược `update.json` về bản release ổn định liền trước.
