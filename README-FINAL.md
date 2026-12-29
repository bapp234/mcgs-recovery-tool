# MCGS Recovery Tool — bản final (v1.1.6)

## Build 1 file exe cho khách (trên Windows của Amelia)
1. Giải nén gói, bấm đúp `BUILD-EXE.bat` (máy build cần Rust từ rustup.rs + JDK 17+ để biên dịch assembler; lần đầu cần mạng tải crate + runtime ~60MB, cache trong `runtime-cache\`).
2. Script tự tạo cặp khóa license trong `admin\`, tải runtime portable chính thức và kiểm tra SHA-256:
   - Python 3.12.10 embeddable amd64 từ python.org (PSF License), hash đối chiếu file SPDX của python.org.
   - Eclipse Temurin JRE 21 LTS Windows x64 từ Adoptium API (GPLv2 with Classpath Exception), hash đối chiếu checksum Adoptium.
   - Biên dịch sẵn `McgsJetAssembler*.class` gồm class nội bộ `$1` (`--release 17`) nên khách chỉ cần JRE, không cần JDK/javac.
   Cả ba nhúng vào 1 exe duy nhất.
3. Gửi khách duy nhất `dist\khach\MCGS-Recovery-Tool.exe` (dự kiến ~70-85MB).
4. Giữ riêng `dist\admin\` (keygen + khóa riêng). **Tuyệt đối không gửi khách, không commit công khai.**
5. Máy khách **không cần cài Python/JDK, không cần PATH**. Lần đầu chạy exe tự giải nén runtime ra `C:\mcgs-recovery-runtime-1.1.6-<hash>` (thư mục ASCII an toàn, ~180MB), các lần sau dùng lại. Subprocess chạy ngầm, không bật terminal.

Không dùng exe cross-compile mingw từ Linux (từng crash 0xC0000005); build native trên Windows là đường đã chạy được.

## Giao diện (v1.1.0)
Tối + hổ phách, góc vuông, menu bar kiểu McgsPro, mọi thông tin nằm trong log terminal (`[OK]`/`[!!]`/`[XX]`). Không hiện số lượt demo, không checkbox.
- **Tệp(F)**: Chọn thư mục…, Thư mục xuất… (chọn một lần, tool nhớ trong `license.json`), Mở thư mục kết quả, Sao chép log, Xóa log, Thoát.
- **Kích hoạt(K)**: mã máy (sao chép được) + ô dán key + nút Kích hoạt. Trạng thái kích hoạt hiện ở góc phải thanh menu.
- **Trợ giúp(H)**: Kiểm tra cập nhật, Hướng dẫn sử dụng (mở `Huong-dan-MCGS-Recovery-Tool.pdf` đặt cạnh exe), Về tool này.
- Thân: nút **Chọn thư mục** + **CHẠY** cạnh nhau, log bên dưới. Bấm CHẠY là tự quét, tự kiểm tra component/locale/mật khẩu project, báo hết trong log. Thay bảng thiếu component bằng ô ghi chú: tắt nội bộ (giữ bảng thật). Mật khẩu mở project: tự phát hiện và gỡ, không có mật khẩu thì giữ nguyên file gốc từng byte.
- **Modal locale**: mở tool mà locale hệ thống không phải zh-CN (codepage ≠ 936) thì hiện hộp "Chưa đúng locale", khách bấm **Đổi giúp tôi** thì tool nâng quyền đổi locale sang Chinese (Simplified) + hẹn khởi động lại sau 30 giây (hủy bằng `shutdown /a`), bấm **Để sau** thì chạy tiếp và cảnh báo trong log. Ô "Không hỏi lại lần sau" được nhớ.

## Phím tắt (keybindings)
Mặc định: `Ctrl+O` Chọn thư mục, `F5`/`Ctrl+Enter` CHẠY, `Alt+F`/`Alt+K`/`Alt+H` mở menu Tệp/Kích hoạt/Trợ giúp, `Ctrl+Shift+C` Sao chép log, `Ctrl+L` Xóa log, `Ctrl+E` Mở thư mục kết quả, `Esc` đóng modal/menu. Phím tắt hiện cạnh mục menu tương ứng.
Sửa phím trong `%APPDATA%\MCGSRecovery\keybindings.json` (tool tự tạo file mẫu lần đầu chạy; một action nhận 1 chuỗi `"Ctrl+O"` hoặc mảng `["F5","Ctrl+Enter"]`; khởi động lại tool để áp dụng). File lỗi thì tool log một dòng cảnh báo và dùng phím mặc định.

## Demo / Full
- Demo: tối đa **3 lần khôi phục thành công**, đếm bền trong `%APPDATA%\MCGSRecovery\license.json` (giao diện không hiện số lượt). Thư mục xuất có hậu tố `-DEMO`, báo cáo có cảnh báo DEMO. Hết lượt khóa khôi phục.
- Khách gửi **mã máy** trong menu Kích hoạt(K). Amelia chạy `CAP-KEY.bat`, nhập mã máy, copy key `MCGS1...` gửi khách.
- Khách dán key, bấm **Kích hoạt**: full không giới hạn, bỏ hậu tố/cảnh báo DEMO. Key ký Ed25519 offline, gắn đúng mã máy; sửa key hoặc dùng máy khác sẽ bị từ chối.
- Lưu ý: demo counter lưu local nên người rành kỹ thuật có thể xóa file state để reset; đây là rào demo, không phải DRM tuyệt đối.

## Dùng
Giao diện v1.1.6 (mockup C từ v1.1.4): cột trái Chọn thư mục / CHẠY / Làm mới (Ctrl+R, quét lại hàng đợi, trạng thái về chờ) / Clear (Ctrl+Shift+Delete, xóa hàng đợi + log), dưới hiện thư mục xuất + số thư mục hàng đợi. Bên phải trên là danh sách hàng đợi từng dòng (chờ/đang chạy/xong kèm đường dẫn recovered.mcp/lỗi), dưới là log màu ([OK] xanh, [!!] vàng, [XX] đỏ, đường dẫn xanh dương). Chọn nhiều thư mục cùng lúc bằng Ctrl/Shift → CHẠY xử lý lần lượt, một thư mục lỗi không dừng hàng đợi. Mỗi thư mục xong, log thêm khối ===== KẾT QUẢ (thư mục xuất, file recovered.mcp kèm MB/cửa sổ/control) với nút Mở thư mục kết quả + Mở file .MCP. Log bấm vào rồi Ctrl+A chọn hết, Ctrl+C sao chép text thuần. Thư mục xuất chọn một lần trong menu Tệp(F) rồi tool nhớ.
Mỗi backup ra thư mục riêng theo tên (trùng tên tự thêm hậu tố), bên trong `recovered.mcp` + `bao-cao-khoi-phuc.md`.
CLI vẫn còn: `scan`, `recover [--replace-plugins] [--reset-project-password]`, `batch`, `machine-id`, `activate <KEY>`, `check-components`, `license-status`.

## Cập nhật tự động (Trợ giúp → Kiểm tra cập nhật)

Kiến trúc GitHub (2 repo):
- **Source: `bapp234/mcgs-recovery-tool` — PRIVATE.** Không public source, không khóa riêng/admin/sample khách trong repo (xem `.gitignore`).
- **Phát hành: `bapp234/mcgs-recovery-tool-releases` — PUBLIC, chỉ chứa bản build** (`update.json` ở nhánh `main` + file exe đính kèm GitHub Releases). Repo private thì khách tải release asset phải có token/đăng nhập, nên không dùng repo source để phát hành; nhúng token vào exe là lộ token. Repo releases public thì khách tải cập nhật **không cần tài khoản GitHub**. Đánh đổi: ai cũng tải được exe demo (vẫn khóa demo 3 lượt + key theo máy), source vẫn kín.
- Tool đọc manifest tại `https://raw.githubusercontent.com/bapp234/mcgs-recovery-tool-releases/main/update.json`.

Quy trình ra bản mới (tự động từ 2026-12-29, Amelia không build tay nữa):
1. Tăng `version` trong `Cargo.toml`, push lên repo private, tạo tag `v<version>`
   (tag phải khớp Cargo.toml, lệch là workflow dừng). Hoặc tab Actions →
   Build + Release → Run workflow (version lấy từ Cargo.toml, điền notes nếu muốn).
2. GitHub Actions (`.github/workflows/release.yml`, windows-latest) tự: khôi phục
   binary assets (`ci/restore-binaries.ps1`: base64 font/component/typeinfo +
   jars Maven Central, kiểm SHA-256 hết), ghi khóa riêng từ secret
   `MCGS_LICENSE_PRIVATE_KEY` vào file tạm, chạy `BUILD-EXE.ps1 -Ci`
   (Python embeddable + Temurin JRE tải + kiểm SHA, javac assembler đủ `$` class,
   cargo build release, public key suy từ khóa riêng — khớp exe v1.1.3 nếu secret
   là đúng khóa admin hiện tại; secret `MCGS_LICENSE_PUBLIC_KEY` nếu có sẽ chặn
   khi lệch), xóa khóa riêng khỏi runner.
3. Workflow tự tạo Release `v<version>` ở repo releases bằng secret
   `RELEASES_TOKEN` (fine-grained PAT, Contents RW chỉ repo releases), đính exe,
   tính SHA-256, commit `update.json` mới lên `main` repo releases.
4. Khách bấm Kiểm tra cập nhật: tool tải manifest, so phiên bản, tải exe, **kiểm SHA-256 khớp mới thay**, đổi tên bản cũ thành `.old.exe`, tự khởi động lại. Mất mạng/manifest lỗi thì log cảnh báo, tool dùng tiếp bình thường.

Secrets dán một lần ở repo private (Settings → Secrets and variables → Actions):
`MCGS_LICENSE_PRIVATE_KEY` (nội dung `admin\mcgs-license-private.key`, đã dán
2026-12-29), `MCGS_LICENSE_PUBLIC_KEY` (khuyến nghị, nội dung
`admin\license_public_key.txt`), `RELEASES_TOKEN` (fine-grained PAT chỉ repo
releases, Contents: Read and write). Khóa riêng KHÔNG commit vào repo.

## Chống dịch ngược (mức obfuscation)
- Lõi (Python core, `typeinfo_336.bin`, `McgsJetAssembler.java`/`.class`, jars) được **mã hóa ChaCha20 + HMAC-SHA256 lúc build** (`build.rs` → `core.pack` nhúng trong exe). Lúc chạy giải mã vào thư mục tạm riêng, khóa quyền chỉ user hiện tại (icacls), **xóa ngay sau khi chạy xong** — không để `.py` đọc được trong thư mục runtime cố định. Python/JRE portable (phần mềm công khai) vẫn giải nén bình thường.
- Bản release: strip symbol, LTO, codegen-units=1, panic=abort, opt-level=3. Chuỗi nhạy cảm (URL cập nhật, đường dẫn license, hằng kiểm key) XOR-che lúc biên dịch. Kiểm tra debugger cơ bản (`IsDebuggerPresent`, chỉ bản release Windows): phát hiện thì log và tự đóng.
- **Giới hạn thật**: khóa giải mã nằm trong binary (đã tách + che), nên đây là rào chống đọc trộm/dịch ngược nhanh, không phải bảo mật tuyệt đối trước người quyết tâm phân tích binary. Muốn chắc hơn nữa: biên dịch lõi thành native (Nuitka/viết lại Rust) hoặc đưa xác thực key lên server — chưa làm.

## Reset mật khẩu mở project

Tool tự phát hiện và gỡ khi CHẠY (CLI: `--reset-project-password`), chỉ dùng cho project được chủ sở hữu ủy quyền. Cơ chế đã chứng minh bằng file mẫu đặt mật khẩu thật trong McgsPro 3.3.6 (2026-12-29): mật khẩu project mã hóa 64 byte đầu của mỗi blob cửa sổ/thiết bị/chiến lược, mã hóa toàn bộ ACCESSRIGHT và thêm dấu System VERSION. Tool gỡ không cần biết mật khẩu: khôi phục header mẫu, lấy bản plaintext chiến lược từ StgyAndTrigger, khôi phục ACCESSRIGHT từ object runtime trong cùng backup, xóa dấu VERSION, dựng lại vào file Jet mới không mật khẩu database. Không phát hiện mật khẩu thì giữ nguyên file gốc từng byte. Cần thư mục backup đầy đủ (context.dat/index.dat) chứ không chỉ riêng #BKCompreProj.bin. Giữ nguyên toàn bộ dữ liệu và tài khoản/mật khẩu runtime (SecurityUser); mật khẩu riêng từng cửa sổ và mật khẩu đăng nhập runtime không đổi. Backup không upload vốn không mang mật khẩu mở project. Mở kiểm chứng bằng McgsPro trước khi nạp HMI.

**Fix 2026-12-29 (bảng Recipe/báo lỗi trắng):** nguyên nhân không nằm ở payload control plugin (so byte với file gốc chỉ lệch padding rác sau tên font GBK) mà ở row `TYPEINFO` (System iID 10) bị thiếu trong file khôi phục — đó là registry class/type của editor, thiếu nó McgsPro báo 构件不支持或动态库路径不匹配 + 数据读取失败 và bảng trắng dù đã cài đủ ActiveX + locale zh-CN. Tool nay đóng kèm template `core/typeinfo_336.bin` (trích từ project mẫu G-series 1024x600 trong bộ cài McgsPro 3.3.6.6354 chính hãng, có đủ entry AlarmTableView/AlarmScrollBar/DrawRecipe) và `rebuild.py` chèn row TYPEINFO mặc định. Amelia đã kiểm chứng 2026-12-29: bảng Recipe GOC hiện thật, lỗi plugin báo lỗi hết; F4 còn 1 lỗi 所选配方组不存在 (nhóm recipe đã chọn không tồn tại) trên DrawRecipe. **Fix tiếp 2026-12-29:** blob `MCGS_RECIPE_GR1` khôi phục ghi 0 ở 4 byte đầu thay vì version float 320.101 của class recipe — đó là field duy nhất lệch so với file gốc (MCGS_RECIPE_DATA và phần còn lại của blob giống hệt), và McgsPro từ chối định nghĩa nhóm khi version = 0. `rebuild.py` nay ghi 320.101. Thay ô ghi chú tắt nội bộ trong GUI v1.1.0 (CLI: `--replace-plugins` để bật). File test mới: `workspace/your_files/mcgs-plugin-fix-test/recovered-plugin-fix2.MCP` chờ Amelia F4 kiểm chứng hết lỗi nhóm recipe.

**Tự bổ sung component ActiveX (2026-12-29):** tool đóng kèm cây component tương thích (`assets/activex/外挂版本构件/`, trích từ bộ cài McgsPro 3.3.6.6354) trong exe. Khi mở tool (và trước lần khôi phục đầu tiên) tool tự tìm McgsPro (registry mở file .mcp + `C:\McgsPro\Program`, `D:\mcgspro\program`…), kiểm tra 3 file `AlarmTableView.ui`/`AlarmScrollBar.ui`/`DrawRecipe.ui` ở `Program\ActiveX\外挂版本构件\...`; thiếu thì tự chép phần còn thiếu (không ghi đè file đã có), log tiếng Việt trong nhật ký; lỗi quyền thì báo chạy Run as administrator. Locale hệ thống không phải zh-CN (codepage ≠ 936): v1.1.0 hiện modal hỏi khách, khách đồng ý mới tự đổi + hẹn restart. Cảnh báo môi trường cũng ghi vào cuối `bao-cao-khoi-phuc.md`. CLI: `mcgs-recovery-tool check-components`. Với khách, gọi là "component tương thích" đi kèm tool.

**Fix v1.1.1 (2026-12-29, lỗi chạy thư mục upload thật trên Windows):** bản đầy đủ không mật khẩu từng fail ở bước tự kiểm tra mật khẩu vì core gọi Java `dumpfull` không cần thiết và nuốt mất stderr của assembler (chỉ còn traceback Python). Nay nhận diện khóa bằng Python thuần (header hằng MCGS-SET DOCUMENT còn nguyên văn = không khóa; mẫu thật 43–45 lần, mẫu khóa 0 lần): không khóa thì giữ nguyên từng byte, không gọi Java; có khóa mới dumpfull + gỡ. Classpath jars liệt kê tường minh thay wildcard `jars\*`. Lỗi Java hiện thông điệp thật của assembler với tiền tố [XX], core không còn in traceback thô, GUI phân loại dòng traceback là [XX]. Scan mode full không còn liệt kê losses runtime (project gốc giữ nguyên group/comment/ảnh). Kiểm chứng: upload thật ra file khớp từng byte recovered-upload.mcp 5.672.960B; backup đầy đủ khóa dựng từ mẫu test-mat-khau gỡ thành công VERIFY OK; partial objects VERIFY OK 4.792.320B; cargo test 10/10 + check windows-gnu pass. Amelia build lại exe bằng BUILD-EXE.bat và chạy lại thư mục upload trên Windows để xác nhận.

**Fix v1.1.2 (2026-12-29, Amelia test v1.1.1 trên Windows):** case không-upload dịch ngược tới bước lắp file cuối thì McgsJetAssembler exit 1, traceback rebuild.py. Nguyên nhân trực tiếp trên Windows không quan sát được vì rebuild.py còn dùng classpath wildcard `jars\*` (bản sửa v1.1.1 chỉ sửa mcgs_core.py) và `run(check=True)` nuốt stderr của Java. Nay: classpath liệt kê tường minh từng jar ở mọi nơi gọi Java (rebuild.py, mcgs_core.py, BUILD-EXE.ps1 javac), log in danh sách jar + kích thước, thiếu jar/class báo rõ; lỗi Java hiện thông điệp thật của assembler tiền tố [XX], không traceback thô. Chọn nhiều thư mục cùng lúc + hàng đợi [i/n], lỗi một thư mục không dừng hàng đợi, tổng kết cuối, demo đếm từng lượt thành công. Log chọn được toàn bộ: Ctrl+A/Ctrl+C trong vùng log, menu Tệp > Sao chép log, phím `copy_log` mặc định Ctrl+Shift+C trong keybindings.json. Kiểm chứng: core khong-upload mẫu VERIFY OK 4.792.320B, upload thật byte-identical 5.672.960B, CLI batch 3 mục (1 lỗi giữa) chạy tiếp + tổng kết, cargo test 10/10, check Linux + windows-gnu pass. Amelia build lại exe bằng BUILD-EXE.bat, chạy lại thư mục khong upload trên Windows xác nhận assembler qua; nếu vẫn lỗi, log nay hiện thẳng thông điệp Java.

**Fix v1.1.3 (2026-12-29, log thật v1.1.2 trên Windows):** nguyên nhân Java exit 1 cuối cùng đã lộ: file lắp xong đủ bảng (recovered-staged.mcp 4.792.320B) rồi bước verify sập `NoClassDefFoundError: McgsJetAssembler$1` — `build.rs` chỉ đóng `McgsJetAssembler.class` vào core.pack, bỏ class nội bộ tổng hợp `McgsJetAssembler$1.class` mà javac sinh cho switch trên enum `DataType` trong `unmapType`. Nay: build.rs đóng TOÀN BỘ `runtime/classes/*.class` và panic rõ ràng nếu class tham chiếu `$...` mà thiếu file; BUILD-EXE.ps1 xóa class cũ trước khi biên dịch, kiểm tra có `$*.class` mới build tiếp; core Python + GUI chỉ nhận thư mục classes đủ cả class chính lẫn `$*.class`. Kiểm chứng: tái hiện đúng lỗi khi chỉ có class chính, đủ class thì dumpfull qua; pipeline khong-upload VERIFY OK 4.792.320B, upload byte-identical 5.672.960B; giả lập thiếu `$1` lúc build thì cargo fail với thông điệp rõ; cargo test 10/10, check windows-gnu pass. Amelia build lại exe bằng BUILD-EXE.bat, chạy lại khong upload + upload trên Windows xác nhận.

**UI v1.1.4 (2026-12-29, Amelia chốt mockup C sửa):** cột trái Chọn thư mục/CHẠY/Làm mới/Clear + thư mục xuất + số hàng đợi; phải trên danh sách hàng đợi trạng thái từng thư mục, phải dưới log màu phân biệt [OK]/[!!]/[XX]/đường dẫn, khối KẾT QUẢ sau mỗi thư mục với nút Mở thư mục kết quả + Mở file .MCP; Ctrl+A/Ctrl+C copy log text thuần; phím mới refresh Ctrl+R, clear_all Ctrl+Shift+Delete. Hành vi cũ giữ nguyên (hàng đợi lần lượt, demo 3, key, component tự cài, locale modal, cập nhật). Kiểm chứng: cargo check Linux + windows-gnu pass, cargo test 13/13, core batch upload + khong-upload 2/2 (upload byte-identical 5.672.960B, khong-upload VERIFY OK 4.792.320B). Chưa tag phát hành; chờ secret RELEASES_TOKEN xong mới tag v1.1.4 cho CI tự build + Release.

**Fix v1.1.5 (2026-12-29, Amelia test v1.1.4 trên Windows: CI build + cập nhật + kích hoạt chạy, hàng đợi 3/4, tpcbackup lỗi đúng):** (1) Cập nhật để lại `MCGS-Recovery-Tool.old.exe` cạnh exe mới — bản mới xóa một lần ngay lúc khởi động khi bản cũ chưa thoát, file còn khóa nên thất bại im lặng. Nay `update::cleanup_leftovers()` thử lại trong thread nền ~15 giây cho cả `.old.exe` + `.new.exe` (không tự xóa chính mình), vẫn không được thì hẹn xóa lúc reboot qua MoveFileEx MOVEFILE_DELAY_UNTIL_REBOOT và lần mở sau thử lại. (2) Hai nút Mở thư mục kết quả / Mở file .MCP trong khối KẾT QUẢ không bấm được — khung log `interact(Sense::click)` phủ toàn bộ log đăng ký sau nút nên nuốt click, label log selectable cũng tranh hit-test. Nay chỉ đọc vị trí click từ input để set log_focused (Ctrl+A/Ctrl+C giữ nguyên), label log/kết quả selectable(false). Chưa tag; Amelia bấm Run workflow phát hành v1.1.5.

**Fix v1.1.6 (2026-12-29, regression flie backup):** đường dẫn plugin trong một số backup đã ở dạng editor với backslash kép `@\\ActiveX\\外挂版本构件\\...\\<Name>.ui#<label>[<ver>]` thay vì dạng runtime `@\<Name>.drv#...`; parser cũ không nhận, fallback làm hỏng 8 plugin Recipe/alarm, F4 báo component không hỗ trợ/đường dẫn không khớp. Nay `parse_plugin_path()` chuẩn hóa mọi cụm backslash/dấu / thành một `\` rồi nhận cả dạng `.drv` lẫn `.ui`, file xuất luôn ghi đường dẫn chuẩn `@\ActiveX\外挂版本构件\<category>\<Name>.ui#<label>[<ver>]` như bản khong upload đã qua F4 0 lỗi. Chưa tag; Amelia bấm Run workflow phát hành v1.1.6.
