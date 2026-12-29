# MCGS Recovery Tool

Khôi phục project McgsPro `.MCP` từ backup màn hình HMI MCGS.

## Hai trường hợp

1. **Đầy đủ** — backup có `#BKCompreProj.bin` (lúc nạp có bật upload):
   tool giải nén ra file `.MCP` gốc, giữ nguyên group/comment/ảnh gốc.
2. **Không đầy đủ** — không có file trên: tool dịch ngược runtime
   (biến, 41+ cửa sổ, control, thiết bị, strategy/script, recipe, ngôn ngữ,
   phân quyền) và lắp file `.MCP` sửa được trong McgsPro, kèm báo cáo
   mất mát. Mất mát giới hạn của backup: group bị phẳng, ảnh gốc độ phân
   giải cao, comment script, mật khẩu user để trống.

## Yêu cầu máy chạy

- Python 3.10+ trong PATH (`python --version` kiểm tra).
- JDK 17+ trong PATH hoặc đặt `JAVA_HOME` (chỉ luồng không đầy đủ cần,
  để lắp file Jet .MCP). Tải Temurin JDK: https://adoptium.net
- Mở file kết quả bằng McgsPro đúng phiên bản; Windows system locale
  Chinese (Simplified, Mainland China) để đọc đúng project Trung.

## Cách chạy

- Giao diện: chạy `mcgs-recovery-tool` (Linux) / `mcgs-recovery-tool.exe`
  (Windows sau khi build), chọn thư mục backup + thư mục xuất,
  bấm **Quét backup** rồi **Khôi phục**. Giao diện kiểu iOS native
  (card bo góc, segmented control, chip trạng thái), chuyển Sáng/Tối
  ở góc phải trên.
- Dòng lệnh:
  ```
  mcgs-recovery-tool scan <thư_mục_backup>
  mcgs-recovery-tool recover <thư_mục_backup> <thư_mục_xuất>
  ```
  Kết quả: `recovered.mcp` + `bao-cao-khoi-phuc.md` trong thư mục xuất.

Lõi converter (Python + Java assembler) nhúng sẵn trong binary; nếu đặt
thư mục `core/` cạnh file chạy, tool ưu tiên dùng bản đó.

Trên Windows, lõi nhúng được giải nén ra `%SystemDrive%\mcgs-recovery-core-0.2.5`
(đường dẫn ASCII) thay vì `%TEMP%`: username có dấu tiếng Việt làm
javac/java đọc sai filename đối số theo codepage hệ thống
("Invalid filename"), kể cả khi có `-encoding UTF-8`. Thư mục làm việc
tạm cũng đặt ở `%SystemDrive%\mcgs-recovery-work-*`; file kết quả vẫn
ghi đúng thư mục xuất bạn chọn, kể cả thư mục có dấu.

## Build

Linux/macOS:
```
cargo build --release
```

Windows (PowerShell, cần Rust từ https://rustup.rs):
```
cargo build --release
# file chạy: target\release\mcgs-recovery-tool.exe
```

## Giới hạn

- Đã kiểm chứng trên McgsPro 3.3.6, project 1024×600, 41 cửa sổ.
  Phiên bản/model khác chưa test.
- Driver/component tùy chỉnh của project (H5U, OPC UA…) không nằm trong
  backup; cần gói driver Windows từ máy lập trình để compile/nạp HMI.
- Chưa test nạp xuống HMI thật; luôn lưu bản copy và config check (F4)
  trước khi nạp.

## Nếu giao diện không mở (Windows)

Bản Windows là GUI subsystem, không mở terminal trống; từ v0.2.4 mọi subprocess (Python/javac/java) chạy ngầm bằng CREATE_NO_WINDOW, log hiện trong mục Nhật ký của giao diện.
Chạy bằng `CHAY-TOOL.bat` trong gói Windows: bat kiểm tra Python/JDK,
chờ tool đóng, nếu lỗi thì giữ cửa sổ, hiện log và `pause`.
Mọi lỗi khởi động/panic ghi vào `mcgs-recovery-tool.log` cạnh exe
và hiện hộp thoại lỗi. Tool tự thử renderer OpenGL (glow) rồi
wgpu (DirectX/Vulkan); ép bằng `MCGS_RENDERER=glow` hoặc `wgpu`.
Còn lỗi thì gửi file `mcgs-recovery-tool.log` để debug.
Nhớ giải nén zip ra thư mục riêng, đừng chạy thẳng trong zip.
