//! Tự kiểm tra + bổ sung component tương thích ActiveX của McgsPro.
//!
//! Bảng Recipe/báo lỗi trong project là control plugin, McgsPro chỉ
//! vẽ được khi máy có component ở
//! `Program\ActiveX\外挂版本构件\...`. Nhiều bản cài thiếu thư mục
//! ActiveX (trống) nên bảng trắng + báo Invalid Obj. Tool đóng kèm
//! cây component (trích từ bộ cài McgsPro 3.3.6.6354) và tự chép
//! phần còn thiếu vào thư mục cài McgsPro, không ghi đè file đã có.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Cây component đóng kèm: (đường dẫn dưới `Program\ActiveX`, nội dung).
const ACTIVEX_FILES: &[(&str, &[u8])] = &[
    ("外挂版本构件/报警浏览动画构件/AlarmTableView.ui",
     include_bytes!("../assets/activex/外挂版本构件/报警浏览动画构件/AlarmTableView.ui")),
    ("外挂版本构件/报警条动画构件/AlarmScrollBar.ui",
     include_bytes!("../assets/activex/外挂版本构件/报警条动画构件/AlarmScrollBar.ui")),
    ("外挂版本构件/配方构件/DrawRecipe.ui",
     include_bytes!("../assets/activex/外挂版本构件/配方构件/DrawRecipe.ui")),
    ("外挂版本构件/GIF/DrawGif.ui",
     include_bytes!("../assets/activex/外挂版本构件/GIF/DrawGif.ui")),
    ("外挂版本构件/XY曲线/XYPicture.ui",
     include_bytes!("../assets/activex/外挂版本构件/XY曲线/XYPicture.ui")),
    ("外挂版本构件/二维码/DrawQRcode.ui",
     include_bytes!("../assets/activex/外挂版本构件/二维码/DrawQRcode.ui")),
    ("外挂版本构件/键盘按钮动画构件/DrawButtonKeycode.ui",
     include_bytes!("../assets/activex/外挂版本构件/键盘按钮动画构件/DrawButtonKeycode.ui")),
];

/// 3 component bắt buộc cho bảng Recipe/báo lỗi.
const REQUIRED: &[&str] = &[
    "外挂版本构件/报警浏览动画构件/AlarmTableView.ui",
    "外挂版本构件/报警条动画构件/AlarmScrollBar.ui",
    "外挂版本构件/配方构件/DrawRecipe.ui",
];

/// Bộ driver PLC đóng kèm (H3U, H5U, OPC UA): (đường dẫn dưới `Program\Drivers`, nội dung).
const DRIVER_FILES: &[(&str, &[u8])] = &[
    ("PLC/汇川/汇川H3U以太网/h3u_modbustcp.dll",
     include_bytes!("../assets/drivers/PLC/汇川/汇川H3U以太网/h3u_modbustcp.dll")),
    ("PLC/汇川/汇川H3U以太网/h3u_modbustcp.ui",
     include_bytes!("../assets/drivers/PLC/汇川/汇川H3U以太网/h3u_modbustcp.ui")),
    ("PLC/汇川/汇川H3U以太网/libh3u_modbustcp_armv5.so",
     include_bytes!("../assets/drivers/PLC/汇川/汇川H3U以太网/libh3u_modbustcp_armv5.so")),
    ("PLC/汇川/汇川H3U以太网/libh3u_modbustcp_armv7.so",
     include_bytes!("../assets/drivers/PLC/汇川/汇川H3U以太网/libh3u_modbustcp_armv7.so")),
    ("PLC/Inovance/H5U/H5U_MODBUSTCP.dll",
     include_bytes!("../assets/drivers/PLC/Inovance/H5U/H5U_MODBUSTCP.dll")),
    ("PLC/Inovance/H5U/H5U_MODBUSTCP.ui",
     include_bytes!("../assets/drivers/PLC/Inovance/H5U/H5U_MODBUSTCP.ui")),
    ("PLC/Inovance/H5U/libH5U_MODBUSTCP_armv5.so",
     include_bytes!("../assets/drivers/PLC/Inovance/H5U/libH5U_MODBUSTCP_armv5.so")),
    ("PLC/Inovance/H5U/libH5U_MODBUSTCP_armv7.so",
     include_bytes!("../assets/drivers/PLC/Inovance/H5U/libH5U_MODBUSTCP_armv7.so")),
    ("PLC/OPCUA/opcuaserver.dll",
     include_bytes!("../assets/drivers/PLC/OPCUA/opcuaserver.dll")),
    ("PLC/OPCUA/OpcuaServer.ui",
     include_bytes!("../assets/drivers/PLC/OPCUA/OpcuaServer.ui")),
    ("PLC/OPCUA/libopcuaserver_armv5.so",
     include_bytes!("../assets/drivers/PLC/OPCUA/libopcuaserver_armv5.so")),
    ("PLC/OPCUA/libopcuaserver_armv7.so",
     include_bytes!("../assets/drivers/PLC/OPCUA/libopcuaserver_armv7.so")),
    ("PLC/OPCUA/opcuaserver_armv5.map",
     include_bytes!("../assets/drivers/PLC/OPCUA/opcuaserver_armv5.map")),
    ("PLC/OPCUA/opcuaserver_armv7.map",
     include_bytes!("../assets/drivers/PLC/OPCUA/opcuaserver_armv7.map")),
];

static DONE: OnceLock<Vec<String>> = OnceLock::new();

/// Chạy kiểm tra/bổ sung component + cảnh báo locale đúng 1 lần mỗi
/// tiến trình. Dòng log gửi qua `log`; trả về các dòng cảnh báo để
/// ghi kèm báo cáo khôi phục.
pub fn ensure(log: &mut dyn FnMut(String)) -> Vec<String> {
    if let Some(warnings) = DONE.get() {
        return warnings.clone();
    }
    let mut lines = Vec::new();
    run(&mut |l| lines.push(l));
    for l in &lines {
        log(l.clone());
    }
    let warnings: Vec<String> = lines
        .into_iter()
        .filter(|l| l.starts_with("CẢNH BÁO"))
        .collect();
    let _ = DONE.set(warnings.clone());
    warnings
}

pub fn drivers_manifest_url() -> String {
    crate::obf!("https://raw.githubusercontent.com/bapp234/mcgs-recovery-tool-releases/main/drivers.json")
}

#[derive(Debug, Clone)]
pub struct DriverPack {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub matches: Vec<String>,
    pub targets: Vec<String>,
    pub url: String,
    pub sha256: String,
}

pub fn parse_drivers_manifest(text: &str) -> Result<Vec<DriverPack>, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("drivers.json không hợp lệ: {e}"))?;
    let arr = v["packs"]
        .as_array()
        .ok_or_else(|| "drivers.json thiếu mảng \"packs\"".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let get = |k: &str| {
            item[k]
                .as_str()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("pack thiếu trường \"{k}\""))
        };
        let str_list = |k: &str| -> Result<Vec<String>, String> {
            let xs = item[k]
                .as_array()
                .ok_or_else(|| format!("pack thiếu mảng \"{k}\""))?;
            Ok(xs
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect())
        };
        let targets = str_list("targets")?;
        if targets.is_empty() {
            return Err("pack có \"targets\" rỗng".into());
        }
        out.push(DriverPack {
            id: get("id")?,
            name: get("name")?,
            kind: item["kind"].as_str().unwrap_or("driver").trim().to_string(),
            matches: str_list("matches")?,
            targets,
            url: get("url")?,
            sha256: get("sha256")?.to_ascii_lowercase(),
        });
    }
    Ok(out)
}

#[cfg(target_os = "windows")]
fn collect_lower_filenames(dir: &Path, out: &mut std::collections::HashSet<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_lower_filenames(&p, out);
        } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            out.insert(name.to_ascii_lowercase());
        }
    }
}

#[cfg(target_os = "windows")]
fn pack_needs_install(root: &Path, pack: &DriverPack) -> bool {
    let primary_files: Vec<String> = pack
        .matches
        .iter()
        .filter(|m| {
            let low = m.to_ascii_lowercase();
            low.ends_with(".ui") || low.ends_with(".dll") || low.ends_with(".uid")
        })
        .map(|m| m.to_ascii_lowercase())
        .collect();
    for rel in &pack.targets {
        let dir = root.join(rel);
        if !dir.is_dir() {
            return true;
        }
        if primary_files.is_empty() {
            let empty = std::fs::read_dir(&dir)
                .map(|mut rd| rd.next().is_none())
                .unwrap_or(true);
            if empty {
                return true;
            }
        } else {
            let mut present = std::collections::HashSet::new();
            collect_lower_filenames(&dir, &mut present);
            if primary_files.iter().any(|pf| !present.contains(pf)) {
                return true;
            }
        }
    }
    false
}

/// Tải và cài đặt các gói Driver PLC / ActiveX còn thiếu từ manifest online.
/// - `needed == Some(keys)`: chỉ tải các gói khớp `keys` (từ `DRIVER_NEEDED:`).
/// - `needed == None`: kiểm tra & bổ sung toàn bộ gói còn thiếu trong `drivers.json`.
pub fn sync_online_packs(needed: Option<&[String]>, log: &mut dyn FnMut(String)) {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = needed;
        log("[!!] Đồng bộ driver/component McgsPro chỉ hỗ trợ trên Windows.".into());
    }
    #[cfg(target_os = "windows")]
    {
        let installs = detect_mcgspro_installs();
        sync_online_packs_into(&installs, needed, log);
    }
}

/// Tải và cài đặt các gói Driver PLC / ActiveX còn thiếu vào danh sách bản cài `targets`.
#[cfg(target_os = "windows")]
pub fn sync_online_packs_into(
    installs: &[PathBuf],
    needed: Option<&[String]>,
    log: &mut dyn FnMut(String),
) {
    {
        if installs.is_empty() {
            log("CẢNH BÁO: không tìm thấy thư mục cài McgsPro trên máy nên chưa thể cài driver/component online.".into());
            return;
        }
        log("[OK] Đang kiểm tra danh sách Driver/Component online…".into());
        let url = drivers_manifest_url();
        let text = match crate::update::fetch_text(&url) {
            Ok(t) => t,
            Err(e) => {
                log(format!("[!!] Không tải được danh sách driver/component online ({e}). Tool vẫn dùng bình thường."));
                return;
            }
        };
        let packs = match parse_drivers_manifest(&text) {
            Ok(p) => p,
            Err(e) => {
                log(format!("[!!] {e}"));
                return;
            }
        };

        let selected: Vec<&DriverPack> = packs
            .iter()
            .filter(|pack| match needed {
                None => true,
                Some(keys) => keys.iter().any(|k| {
                    let kl = k.trim().to_ascii_lowercase();
                    !kl.is_empty()
                        && pack
                            .matches
                            .iter()
                            .any(|m| m.to_ascii_lowercase() == kl || kl.contains(&m.to_ascii_lowercase()))
                }),
            })
            .collect();

        if selected.is_empty() {
            log("[OK] Không có gói driver online bổ sung nào khớp với project này.".into());
            return;
        }

        let mut installed_packs = 0usize;
        for pack in selected {
            let missing_roots: Vec<&PathBuf> = installs
                .iter()
                .filter(|root| pack_needs_install(root, pack))
                .collect();
            if missing_roots.is_empty() {
                continue;
            }
            log(format!("[OK] Đang tải gói '{}'…", pack.name));
            let zip_path = std::env::temp_dir().join(format!("mcgs_pack_{}.zip", pack.id));
            if let Err(e) = crate::update::download_file(&pack.url, &zip_path) {
                log(format!("[!!] Tải gói '{}' thất bại: {e}", pack.name));
                let _ = std::fs::remove_file(&zip_path);
                continue;
            }
            match crate::update::sha256_file(&zip_path) {
                Ok(h) if h == pack.sha256 => {}
                Ok(h) => {
                    log(format!("[XX] Gói '{}' sai SHA-256 ({h}), đã hủy.", pack.name));
                    let _ = std::fs::remove_file(&zip_path);
                    continue;
                }
                Err(e) => {
                    log(format!("[XX] Không đọc được gói '{}': {e}", pack.name));
                    let _ = std::fs::remove_file(&zip_path);
                    continue;
                }
            }
            let Ok(bytes) = std::fs::read(&zip_path) else {
                let _ = std::fs::remove_file(&zip_path);
                continue;
            };
            let _ = std::fs::remove_file(&zip_path);

            let mut total_written = 0usize;
            let mut failed_write = false;
            for root in &missing_roots {
                for rel in &pack.targets {
                    let dest = root.join(rel);
                    match crate::runtime::extract_zip_into(&bytes, &dest, false) {
                        Ok(n) => total_written += n,
                        Err(e) => {
                            failed_write = true;
                            log(format!(
                                "CẢNH BÁO: không chép được gói '{}' vào {} ({e}). Hãy đóng McgsPro và chạy tool bằng quyền quản trị (Run as administrator).",
                                pack.name,
                                disp(&dest)
                            ));
                            break;
                        }
                    }
                }
                if !failed_write {
                    log(format!(
                        "[OK] Đã tải & cài bổ sung '{}' ({total_written} file) vào {}.",
                        pack.name,
                        disp(root)
                    ));
                }
            }
            if !failed_write {
                installed_packs += 1;
            }
        }
        log(format!(
            "[OK] Đã kiểm tra xong bộ Driver/Component online (cài mới {installed_packs} gói)."
        ));
    }
}

#[cfg(not(target_os = "windows"))]
fn run(_log: &mut dyn FnMut(String)) {}

/// Codepage hệ thống (ACP) hiện tại, vd "936" cho zh-CN.
/// None nếu không đọc được / không phải Windows.
pub fn system_codepage() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        return reg_query(r"HKLM\SYSTEM\CurrentControlSet\Control\Nls\CodePage", "ACP");
    }
    #[cfg(not(target_os = "windows"))]
    None
}

/// Tên locale hệ thống để hiện trong modal, vd "vi-VN".
pub fn system_locale_name() -> String {
    #[cfg(target_os = "windows")]
    {
        if let Some(name) = reg_query(r"HKCU\Control Panel\International", "LocaleName") {
            if !name.trim().is_empty() {
                return name.trim().to_string();
            }
        }
        if let Some(cp) = system_codepage() {
            return format!("codepage {cp}");
        }
    }
    "không rõ".into()
}

/// True khi locale hệ thống đã là zh-CN (codepage 936) hoặc không
/// phải Windows (không cần modal).
pub fn locale_is_zh_cn() -> bool {
    #[cfg(target_os = "windows")]
    {
        return system_codepage().as_deref() == Some("936");
    }
    #[cfg(not(target_os = "windows"))]
    true
}

#[cfg(target_os = "windows")]
fn run(log: &mut dyn FnMut(String)) {
    let installs = detect_mcgspro_programs();
    if installs.is_empty() {
        log("CẢNH BÁO: không tìm thấy McgsPro trên máy này nên tool chưa tự bổ sung được component bảng Recipe/báo lỗi. Máy mở project cần cài McgsPro 3.3.6 đầy đủ (có thư mục Program\\ActiveX).".into());
    }
    for program in &installs {
        install_into(program, log);
        install_drivers_into(program, log);
    }
    check_locale(log);
}

/// Tìm thư mục gốc chứa `ActiveX\` / `Drivers\` từ thư mục hoặc đường dẫn chứa `McgsSetPro.exe`:
/// - 3.3.6: `<Program>\McgsSetPro.exe` -> trả về `<Program>`
/// - 3.5.2: `<InstallDir>\Bin\McgsSetPro.exe` -> trả về `<InstallDir>`
pub fn resolve_install_root(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    if dir.join("McgsSetPro.exe").exists() {
        let is_bin = dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("Bin"));
        if is_bin {
            if let Some(parent) = dir.parent() {
                if parent.join("Drivers").is_dir() || parent.join("ActiveX").is_dir() {
                    return Some(parent.to_path_buf());
                }
            }
        }
        return Some(dir.to_path_buf());
    }
    if dir.join("Bin").join("McgsSetPro.exe").exists() {
        return Some(dir.to_path_buf());
    }
    None
}

/// Bổ sung component + driver nhúng sẵn vào danh sách `targets` đã chọn.
#[cfg(target_os = "windows")]
pub fn ensure_into(targets: &[PathBuf], log: &mut dyn FnMut(String)) {
    for program in targets {
        install_into(program, log);
        install_drivers_into(program, log);
    }
}

/// Dò tất cả bản cài McgsPro trên máy (Registry + thư mục mặc định + `McgsPro*` ở gốc ổ `C:\`, `D:\`, `E:\`).
#[cfg(target_os = "windows")]
pub fn detect_mcgspro_installs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let push = |p: PathBuf, out: &mut Vec<PathBuf>| {
        if let Some(root) = resolve_install_root(&p) {
            let canon = root.canonicalize().unwrap_or(root);
            if !out.contains(&canon) {
                out.push(canon);
            }
        }
    };
    if let Some(progid) = reg_query(r"HKCR\.mcp", "") {
        if let Some(cmd) = reg_query(&format!(r"HKCR\{progid}\shell\open\command"), "") {
            if let Some(exe) = parse_command_exe(&cmd) {
                if let Some(dir) = exe.parent() {
                    push(dir.to_path_buf(), &mut out);
                }
            }
        }
    }
    for cand in [
        r"C:\McgsPro\Program",
        r"C:\McgsPro",
        r"D:\mcgspro\program",
        r"D:\McgsPro\Program",
        r"D:\McgsPro",
        r"C:\Program Files\McgsPro\Program",
        r"C:\Program Files\McgsPro",
        r"C:\Program Files (x86)\McgsPro\Program",
        r"C:\Program Files (x86)\McgsPro",
    ] {
        push(PathBuf::from(cand), &mut out);
    }
    for drive in ["C:\\", "D:\\", "E:\\"] {
        if let Ok(rd) = std::fs::read_dir(drive) {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if name.starts_with("mcgspro") {
                    push(p.join("Program"), &mut out);
                    push(p.join("McgsPro").join("Program"), &mut out);
                    push(p.join("Bin"), &mut out);
                    push(p, &mut out);
                }
            }
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
pub fn detect_mcgspro_installs() -> Vec<PathBuf> {
    Vec::new()
}

/// Giữ tên hàm nội bộ cũ gọi qua `detect_mcgspro_installs`.
#[cfg(target_os = "windows")]
fn detect_mcgspro_programs() -> Vec<PathBuf> {
    detect_mcgspro_installs()
}

#[derive(Debug, Clone)]
pub struct LocalDriverCluster {
    pub ui_name: String,
    pub stem: String,
    pub source_label: String,
    pub files: Vec<(String, Vec<u8>)>,
}

fn is_driver_payload_ext(name_lower: &str) -> bool {
    [
        ".ui", ".dll", ".so", ".map", ".ini", ".xml", ".cfg", ".png", ".bmp",
        ".der", ".pem", ".crt", ".key", ".chm",
    ]
    .iter()
    .any(|ext| name_lower.ends_with(ext))
}

fn safe_ascii_stem(ui_name: &str) -> String {
    let base = ui_name.rsplit_once('.').map(|(s, _)| s).unwrap_or(ui_name);
    let cleaned: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "driver".to_string()
    } else {
        trimmed.to_string()
    }
}

fn build_cluster_from_files(
    items: Vec<(String, Vec<u8>)>,
    source_label: String,
    log: &mut dyn FnMut(String),
) -> Option<LocalDriverCluster> {
    let mut ui_name: Option<String> = None;
    let mut has_bin = false;
    let mut has_drv_legacy = false;
    let mut kept = Vec::new();
    for (fname, bytes) in items {
        let low = fname.to_ascii_lowercase();
        if low.ends_with(".ui") && ui_name.is_none() {
            ui_name = Some(fname.clone());
        }
        if low.ends_with(".dll") || low.ends_with(".so") {
            has_bin = true;
        }
        if low.ends_with(".drv") {
            has_drv_legacy = true;
        }
        if is_driver_payload_ext(&low) {
            kept.push((fname, bytes));
        }
    }
    if let Some(ui) = ui_name {
        if has_bin {
            let stem = safe_ascii_stem(&ui);
            return Some(LocalDriverCluster {
                ui_name: ui,
                stem,
                source_label,
                files: kept,
            });
        }
    }
    if has_drv_legacy {
        log(format!(
            "[!!] Bỏ qua gói MCGSE 7.7 cũ (không tương thích McgsPro 3.x): {source_label}"
        ));
    }
    None
}

fn collect_companion_subdir_files(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, Vec<u8>)>,
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut sub_entries = Vec::new();
    for entry in rd.flatten() {
        sub_entries.push(entry.path());
    }
    // Bỏ qua thư mục con nếu bên trong có .ui riêng (đó là driver độc lập khác).
    let has_own_ui = sub_entries.iter().any(|p| {
        p.is_file()
            && p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.to_ascii_lowercase().ends_with(".ui"))
    });
    if has_own_ui {
        return;
    }
    for p in sub_entries {
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        if p.is_dir() {
            collect_companion_subdir_files(&p, &rel, out);
        } else if p.is_file() && is_driver_payload_ext(&name.to_ascii_lowercase()) {
            if let Ok(bytes) = std::fs::read(&p) {
                out.push((rel, bytes));
            }
        }
    }
}

fn extract_rar_to_temp(rar_path: &Path) -> Result<PathBuf, String> {
    static RAR_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = RAR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("mcgs_rar_{}_{}", std::process::id(), seq));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)
        .map_err(|e| format!("không tạo được thư mục tạm giải nén .rar: {e}"))?;

    let dir_nonempty = |d: &Path| {
        std::fs::read_dir(d)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(false)
    };

    let mut ok = false;
    // 1) tar tích hợp sẵn trên Windows 10/11 (bsdtar hỗ trợ cả .rar)
    let mut c_tar = std::process::Command::new("tar");
    if let Ok(out) = crate::no_window(&mut c_tar)
        .arg("-xf")
        .arg(rar_path)
        .arg("-C")
        .arg(&tmp)
        .output()
    {
        if out.status.success() && dir_nonempty(&tmp) {
            ok = true;
        }
    }
    // 2) WinRAR UnRAR.exe nếu có
    if !ok {
        for unrar in [
            r"C:\Program Files\WinRAR\UnRAR.exe",
            r"C:\Program Files (x86)\WinRAR\UnRAR.exe",
        ] {
            if Path::new(unrar).is_file() {
                let mut c = std::process::Command::new(unrar);
                if let Ok(out) = crate::no_window(&mut c)
                    .args(["x", "-o+", "-inul"])
                    .arg(rar_path)
                    .arg(format!("{}\\", tmp.display()))
                    .output()
                {
                    if out.status.success() && dir_nonempty(&tmp) {
                        ok = true;
                        break;
                    }
                }
            }
        }
    }
    // 3) 7-Zip 7z.exe nếu có
    if !ok {
        for z7 in [
            r"C:\Program Files\7-Zip\7z.exe",
            r"C:\Program Files (x86)\7-Zip\7z.exe",
        ] {
            if Path::new(z7).is_file() {
                let mut c = std::process::Command::new(z7);
                if let Ok(out) = crate::no_window(&mut c)
                    .args(["x", "-y", &format!("-o{}", tmp.display())])
                    .arg(rar_path)
                    .output()
                {
                    if out.status.success() && dir_nonempty(&tmp) {
                        ok = true;
                        break;
                    }
                }
            }
        }
    }

    if ok {
        Ok(tmp)
    } else {
        let _ = std::fs::remove_dir_all(&tmp);
        Err("Cần giải nén thủ công hoặc cài WinRAR/7-Zip".into())
    }
}

fn scan_local_dir_recursive(
    dir: &Path,
    depth: usize,
    out: &mut Vec<LocalDriverCluster>,
    log: &mut dyn FnMut(String),
) {
    if depth > 4 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut subdirs = Vec::new();
    let mut zips = Vec::new();
    let mut rars = Vec::new();
    let mut files = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            subdirs.push(p);
        } else if p.is_file() {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let low = name.to_ascii_lowercase();
            if low.ends_with(".zip") {
                zips.push((name, p));
            } else if low.ends_with(".rar") {
                rars.push((name, p));
            } else if !name.is_empty() {
                if let Ok(bytes) = std::fs::read(&p) {
                    files.push((name, bytes));
                }
            }
        }
    }
    subdirs.sort();
    zips.sort_by(|a, b| a.0.cmp(&b.0));
    rars.sort_by(|a, b| a.0.cmp(&b.0));

    if !files.is_empty() {
        if let Some(mut cluster) = build_cluster_from_files(files, dir.display().to_string(), log) {
            for sub in &subdirs {
                if let Some(sname) = sub.file_name().and_then(|s| s.to_str()) {
                    collect_companion_subdir_files(sub, sname, &mut cluster.files);
                }
            }
            out.push(cluster);
        }
    }
    for (zname, zp) in zips {
        let Ok(zbytes) = std::fs::read(&zp) else {
            continue;
        };
        match crate::runtime::read_zip_entries(&zbytes) {
            Ok(entries) => {
                let mut groups: std::collections::BTreeMap<String, Vec<(String, Vec<u8>)>> =
                    std::collections::BTreeMap::new();
                for (rel, data) in entries {
                    let (parent, fname) = match rel.rsplit_once('/') {
                        Some((p, f)) => (p.to_string(), f.to_string()),
                        None => (String::new(), rel),
                    };
                    if !fname.is_empty() {
                        groups.entry(parent).or_default().push((fname, data));
                    }
                }
                let mut found_in_zip = 0usize;
                for (grp, gfiles) in groups {
                    let lbl = if grp.is_empty() {
                        zname.clone()
                    } else {
                        format!("{zname}:{grp}")
                    };
                    if let Some(cluster) = build_cluster_from_files(gfiles, lbl, log) {
                        out.push(cluster);
                        found_in_zip += 1;
                    }
                }
                if found_in_zip == 0 {
                    log(format!(
                        "[!!] Bỏ qua file zip không tương thích McgsPro 3.x (MCGSE 7.7 cũ hoặc thiếu .ui/.dll): {zname}"
                    ));
                }
            }
            Err(e) => {
                log(format!("[!!] Không đọc được file zip '{zname}': {e}"));
            }
        }
    }
    for (rname, rp) in rars {
        match extract_rar_to_temp(&rp) {
            Ok(tmp) => {
                let before = out.len();
                let mut logged_77 = false;
                let mut sub_log = |msg: String| {
                    if msg.contains("MCGSE 7.7") {
                        logged_77 = true;
                    }
                    log(msg);
                };
                scan_local_dir_recursive(&tmp, depth + 1, out, &mut sub_log);
                let _ = std::fs::remove_dir_all(&tmp);
                if out.len() == before && !logged_77 {
                    log(format!(
                        "[!!] Bỏ qua file .rar không tương thích McgsPro 3.x (MCGSE 7.7 cũ hoặc thiếu .ui/.dll): {rname}"
                    ));
                }
            }
            Err(e) => {
                log(format!("[!!] Không giải nén được file .rar '{rname}': {e}"));
            }
        }
    }
    for sub in subdirs {
        scan_local_dir_recursive(&sub, depth + 1, out, log);
    }
}

/// Quét đệ quy thư mục kho driver local của người dùng (hỗ trợ thư mục giải nén, `.zip` và `.rar`),
/// chỉ giữ các cụm driver chuẩn McgsPro 3.x (`.ui` + `.dll`/`.so`) và bỏ qua gói MCGSE 7.7 cũ.
pub fn scan_local_driver_source(
    src_dir: &Path,
    log: &mut dyn FnMut(String),
) -> Vec<LocalDriverCluster> {
    let mut clusters = Vec::new();
    if !src_dir.is_dir() {
        log(format!(
            "[XX] Thư mục kho driver không tồn tại: {}",
            src_dir.display()
        ));
        return clusters;
    }
    scan_local_dir_recursive(src_dir, 0, &mut clusters, log);
    // Nếu có nhiều phiên bản trùng tên .ui, giữ bản sau cùng (mới hơn theo thứ tự tên).
    let mut dedup: std::collections::BTreeMap<String, LocalDriverCluster> =
        std::collections::BTreeMap::new();
    for cl in clusters {
        dedup.insert(cl.ui_name.to_ascii_lowercase(), cl);
    }
    dedup.into_values().collect()
}

/// Cài các cụm driver McgsPro 3.x tìm thấy trong `src_dir` vào từng bản cài `targets`
/// (không bao giờ ghi đè file hoặc driver đã có sẵn).
pub fn install_local_drivers_into(
    src_dir: &Path,
    targets: &[PathBuf],
    log: &mut dyn FnMut(String),
) {
    if targets.is_empty() {
        log("CẢNH BÁO: chưa chọn thư mục cài McgsPro nào để nạp driver.".into());
        return;
    }
    log(format!(
        "[OK] Đang quét kho driver local: {}…",
        src_dir.display()
    ));
    let clusters = scan_local_driver_source(src_dir, log);
    if clusters.is_empty() {
        log("[!!] Không tìm thấy cụm driver McgsPro 3.x hợp lệ nào (cần có .ui + .dll/.so).".into());
        return;
    }
    log(format!(
        "[OK] Tìm thấy {} cụm driver McgsPro 3.x hợp lệ trong kho local.",
        clusters.len()
    ));

    for target in targets {
        let drivers_root = target.join("Drivers");
        let mut existing = std::collections::HashSet::new();
        if drivers_root.is_dir() {
            collect_lower_filenames_portable(&drivers_root, &mut existing);
        }
        let mut installed = 0usize;
        let mut skipped = 0usize;
        for cl in &clusters {
            if existing.contains(&cl.ui_name.to_ascii_lowercase()) {
                skipped += 1;
                continue;
            }
            let dest_dir = drivers_root.join("PLC").join("Local").join(&cl.stem);
            if let Err(e) = std::fs::create_dir_all(&dest_dir) {
                log(format!(
                    "CẢNH BÁO: không tạo được thư mục {} ({e}). Hãy đóng McgsPro và chạy tool bằng quyền quản trị (Run as administrator).",
                    dest_dir.display()
                ));
                break;
            }
            let mut wrote_any = false;
            let mut err_flag = false;
            for (rel, bytes) in &cl.files {
                if rel.split(['/', '\\']).any(|seg| seg == ".." || seg.is_empty()) {
                    continue;
                }
                let dest = dest_dir.join(rel);
                if dest.exists() {
                    continue;
                }
                if let Some(parent) = dest.parent() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        log(format!(
                            "CẢNH BÁO: không tạo được thư mục {} ({e}).",
                            parent.display()
                        ));
                        err_flag = true;
                        break;
                    }
                }
                if let Err(e) = std::fs::write(&dest, bytes) {
                    log(format!(
                        "CẢNH BÁO: không chép được {} ({e}). Hãy đóng McgsPro và chạy tool bằng quyền quản trị (Run as administrator).",
                        dest.display()
                    ));
                    err_flag = true;
                    break;
                }
                wrote_any = true;
            }
            if err_flag {
                break;
            }
            if wrote_any {
                existing.insert(cl.ui_name.to_ascii_lowercase());
                installed += 1;
                log(format!(
                    "[OK] Đã cài '{}' ({} file) vào {}",
                    cl.ui_name,
                    cl.files.len(),
                    dest_dir.display()
                ));
            }
        }
        log(format!(
            "[OK] Kết quả tại {}: cài mới {installed} cụm, bỏ qua {skipped} cụm đã có sẵn.",
            target.display()
        ));
    }
}

fn collect_lower_filenames_portable(dir: &Path, out: &mut std::collections::HashSet<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_lower_filenames_portable(&p, out);
        } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            out.insert(name.to_ascii_lowercase());
        }
    }
}

/// Đọc 1 giá trị registry bằng reg.exe (không cần thêm crate).
#[cfg(target_os = "windows")]
fn reg_query(key: &str, value: &str) -> Option<String> {
    let mut cmd = std::process::Command::new("reg");
    cmd.args(["query", key]);
    if value.is_empty() {
        cmd.arg("/ve");
    } else {
        cmd.args(["/v", value]);
    }
    let out = crate::no_window(&mut cmd)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(idx) = line.find("REG_SZ") {
            let v = line[idx + "REG_SZ".len()..].trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Lấy đường dẫn exe từ chuỗi lệnh mở file, vd
/// `C:\McgsPro\Program\McgsSetPro.exe "%1"`.
#[cfg(target_os = "windows")]
fn parse_command_exe(cmd: &str) -> Option<PathBuf> {
    let cmd = cmd.trim();
    let path = if let Some(rest) = cmd.strip_prefix('"') {
        rest.split('"').next()?
    } else {
        // Không có ngoặc kép: cắt tại ".exe"
        let idx = cmd.to_lowercase().find(".exe")? + 4;
        &cmd[..idx]
    };
    Some(PathBuf::from(path.trim()))
}


/// Đường dẫn hiển thị cho khách: bỏ tiền tố extended-length `\\?\`.
#[cfg(target_os = "windows")]
fn disp(p: &Path) -> String {
    p.display().to_string().replace(r"\\?\", "")
}

/// Bổ sung component còn thiếu vào `<Program>\ActiveX`, không ghi đè.
#[cfg(target_os = "windows")]
fn install_into(program: &Path, log: &mut dyn FnMut(String)) {
    let activex = program.join("ActiveX");
    let missing_required: Vec<&str> = REQUIRED
        .iter()
        .copied()
        .filter(|rel| !activex.join(rel).exists())
        .collect();
    if missing_required.is_empty() {
        log(format!(
            "[OK] Component bảng Recipe/báo lỗi: đã đủ trong {}.",
            disp(&activex)
        ));
        return;
    }
    log(format!(
        "Máy thiếu component bảng Recipe/báo lỗi ({}), tool tự bổ sung vào {}…",
        missing_required
            .iter()
            .map(|r| r.rsplit('/').next().unwrap_or(r))
            .collect::<Vec<_>>()
            .join(", "),
        disp(&activex)
    ));
    let mut copied = 0usize;
    for (rel, bytes) in ACTIVEX_FILES {
        let dest = activex.join(rel);
        if dest.exists() {
            continue; // không ghi đè component đã có
        }
        let res = dest
            .parent()
            .map(|p| std::fs::create_dir_all(p))
            .unwrap_or(Ok(()))
            .and_then(|()| std::fs::write(&dest, bytes));
        match res {
            Ok(()) => copied += 1,
            Err(e) => {
                log(format!(
                    "CẢNH BÁO: không chép được {} ({e}). Hãy đóng McgsPro, chạy tool bằng quyền quản trị (chuột phải vào file tool -> Run as administrator) rồi mở lại, hoặc cài lại McgsPro 3.3.6 bản đầy đủ.",
                    disp(&dest)
                ));
                return;
            }
        }
    }
    let still_missing = REQUIRED.iter().any(|rel| !activex.join(rel).exists());
    if still_missing {
        log("CẢNH BÁO: bổ sung component chưa đủ, bảng Recipe/báo lỗi có thể vẫn trắng. Hãy chạy tool bằng quyền quản trị (Run as administrator) hoặc cài lại McgsPro 3.3.6 bản đầy đủ.".into());
    } else {
        log(format!(
            "[OK] Đã bổ sung {copied} file component tương thích vào {}. Mở lại McgsPro để bảng Recipe/báo lỗi hiển thị.",
            disp(&activex)
        ));
    }
}

/// Bổ sung driver PLC (H3U/H5U/OPC UA) còn thiếu vào `<Program>\Drivers`, không ghi đè.
#[cfg(target_os = "windows")]
fn install_drivers_into(program: &Path, log: &mut dyn FnMut(String)) {
    let drivers = program.join("Drivers");
    let missing: Vec<&str> = DRIVER_FILES
        .iter()
        .map(|(rel, _)| *rel)
        .filter(|rel| !drivers.join(rel).exists())
        .collect();
    if missing.is_empty() {
        log(format!(
            "[OK] Driver PLC bổ sung (H3U/H5U/OPC UA): đã đủ trong {}.",
            disp(&drivers)
        ));
        return;
    }
    let mut copied = 0usize;
    for (rel, bytes) in DRIVER_FILES {
        let dest = drivers.join(rel);
        if dest.exists() {
            continue;
        }
        let res = dest
            .parent()
            .map(std::fs::create_dir_all)
            .unwrap_or(Ok(()))
            .and_then(|()| std::fs::write(&dest, bytes));
        match res {
            Ok(()) => copied += 1,
            Err(e) => {
                log(format!(
                    "CẢNH BÁO: không chép được driver {} ({e}). Hãy đóng McgsPro và chạy tool bằng quyền quản trị (Run as administrator).",
                    disp(&dest)
                ));
                return;
            }
        }
    }
    log(format!(
        "[OK] Đã bổ sung {copied} file driver PLC (H3U/H5U/OPC UA) vào {}.",
        disp(&drivers)
    ));
}

/// Locale hệ thống (non-Unicode) phải là zh-CN (codepage 936) thì
/// McgsPro mới đọc đúng đường dẫn thư mục tiếng Trung của component.
/// Chỉ cảnh báo, không tự đổi locale.
#[cfg(target_os = "windows")]
fn check_locale(log: &mut dyn FnMut(String)) {
    let acp = reg_query(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Nls\CodePage",
        "ACP",
    );
    match acp.as_deref() {
        Some("936") => {}
        other => {
            log(format!(
                "CẢNH BÁO: locale hệ thống Windows hiện không phải Chinese (Simplified) (codepage {}), bảng Recipe/báo lỗi có thể không hiển thị trong McgsPro. Cách đổi: Settings -> Time & language -> Language & region -> Administrative language settings -> Change system locale -> Chinese (Simplified, China), rồi khởi động lại máy.",
                other.unwrap_or("?")
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_drivers_manifest, resolve_install_root};

    #[test]
    fn parse_drivers_manifest_valid_and_invalid() {
        let json = r#"{
            "version": 1,
            "packs": [{
                "id": "am600",
                "name": "Inovance AM600",
                "kind": "driver",
                "matches": ["am600.ui"],
                "targets": ["Drivers/PLC/汇川/汇川AM600以太网"],
                "url": "https://example.com/am600.zip",
                "sha256": "ABCDEF"
            }]
        }"#;
        let packs = parse_drivers_manifest(json).unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(packs[0].id, "am600");
        assert_eq!(packs[0].sha256, "abcdef");
        assert!(parse_drivers_manifest(r#"{"version":1}"#).is_err());
    }

    #[test]
    fn resolve_install_root_handles_336_and_352_bin_layout() {
        let base = std::env::temp_dir().join("mcgs_activex_root_test");
        let _ = std::fs::remove_dir_all(&base);

        let dir336 = base.join("v336").join("Program");
        std::fs::create_dir_all(&dir336).unwrap();
        std::fs::write(dir336.join("McgsSetPro.exe"), b"").unwrap();
        assert_eq!(resolve_install_root(&dir336).as_deref(), Some(dir336.as_path()));

        let root352 = base.join("v352");
        let bin352 = root352.join("Bin");
        std::fs::create_dir_all(&bin352).unwrap();
        std::fs::create_dir_all(root352.join("Drivers")).unwrap();
        std::fs::write(bin352.join("McgsSetPro.exe"), b"").unwrap();
        assert_eq!(resolve_install_root(&bin352).as_deref(), Some(root352.as_path()));
        assert_eq!(resolve_install_root(&root352).as_deref(), Some(root352.as_path()));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_local_driver_source_filters_3x_and_skips_77() {
        let base = std::env::temp_dir().join("mcgs_local_scan_test");
        let _ = std::fs::remove_dir_all(&base);
        let d3x = base.join("DemoPlc");
        let d77 = base.join("Legacy77");
        std::fs::create_dir_all(&d3x).unwrap();
        std::fs::create_dir_all(&d77).unwrap();
        std::fs::write(d3x.join("demo_plc.ui"), b"ui").unwrap();
        std::fs::write(d3x.join("demo_plc.dll"), b"dll").unwrap();
        std::fs::write(d77.join("old.drv"), b"drv").unwrap();
        std::fs::write(d77.join("old.dll"), b"dll").unwrap();

        let mut logs = Vec::new();
        let clusters = super::scan_local_driver_source(&base, &mut |l| logs.push(l));
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].ui_name, "demo_plc.ui");
        assert!(logs.iter().any(|l| l.contains("MCGSE 7.7")));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn install_local_drivers_never_overwrites_existing() {
        let base = std::env::temp_dir().join("mcgs_local_install_test");
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("repo");
        let c1 = src.join("Existing");
        let c2 = src.join("NewPlc");
        std::fs::create_dir_all(&c1).unwrap();
        std::fs::create_dir_all(&c2).unwrap();
        std::fs::write(c1.join("exist.ui"), b"NEW_SHOULD_NOT_OVERWRITE").unwrap();
        std::fs::write(c1.join("exist.dll"), b"dll").unwrap();
        std::fs::write(c2.join("new_plc.ui"), b"new_ui").unwrap();
        std::fs::write(c2.join("new_plc.dll"), b"new_dll").unwrap();

        let target = base.join("McgsPro").join("Program");
        let existing_dir = target.join("Drivers").join("PLC").join("Orig");
        std::fs::create_dir_all(&existing_dir).unwrap();
        std::fs::write(existing_dir.join("exist.ui"), b"ORIGINAL").unwrap();

        let mut logs = Vec::new();
        super::install_local_drivers_into(&src, &[target.clone()], &mut |l| logs.push(l));
        assert_eq!(std::fs::read(existing_dir.join("exist.ui")).unwrap(), b"ORIGINAL");
        assert_eq!(
            std::fs::read(target.join("Drivers/PLC/Local/new_plc/new_plc.ui")).unwrap(),
            b"new_ui"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn install_local_drivers_preserves_companion_subdir() {
        let base = std::env::temp_dir().join("mcgs_local_subdir_test");
        let _ = std::fs::remove_dir_all(&base);
        let src = base.join("repo").join("OpcUa");
        let certs = src.join("certs");
        std::fs::create_dir_all(&certs).unwrap();
        std::fs::write(src.join("OpcuaServer.ui"), b"ui").unwrap();
        std::fs::write(src.join("opcuaserver.dll"), b"dll").unwrap();
        std::fs::write(certs.join("opcua_cert.der"), b"cert").unwrap();

        let target = base.join("McgsPro").join("Program");
        std::fs::create_dir_all(&target).unwrap();

        let mut logs = Vec::new();
        super::install_local_drivers_into(&base.join("repo"), &[target.clone()], &mut |l| logs.push(l));
        assert_eq!(
            std::fs::read(target.join("Drivers/PLC/Local/OpcuaServer/certs/opcua_cert.der")).unwrap(),
            b"cert"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
