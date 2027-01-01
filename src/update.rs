//! Kiểm tra cập nhật: tải manifest JSON từ URL cố định, so phiên bản,
//! tải exe mới, kiểm SHA-256, thay chính mình (rename + khởi động lại).
//!
//! Manifest + exe phát hành qua repo public mcgs-recovery-tool-releases
//! (xem quy trình trong README-FINAL.md).
//! Không thêm crate HTTP: Windows dùng PowerShell Invoke-WebRequest,
//! Linux dùng curl. Mất mạng -> log cảnh báo, tool chạy tiếp bình thường.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;

/// URL manifest cập nhật trên GitHub: repo PUBLIC riêng
/// `bapp234/mcgs-recovery-tool-releases` chỉ chứa update.json +
/// exe đính kèm Releases (không source), khách tải không cần
/// đăng nhập/token. Source nằm ở repo PRIVATE
/// `bapp234/mcgs-recovery-tool`. Manifest JSON:
/// {"version":"1.2.0","url":"https://.../MCGS-Recovery-Tool.exe",
///  "sha256":"<hex>","notes":"..."}
pub fn update_manifest_url() -> String {
    crate::obf!("https://raw.githubusercontent.com/bapp234/mcgs-recovery-tool-releases/main/update.json")
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub version: String,
    pub url: String,
    pub sha256: String,
    pub notes: String,
}

pub fn parse_manifest(text: &str) -> Result<Manifest, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("manifest không phải JSON hợp lệ: {e}"))?;
    let get = |k: &str| {
        v[k].as_str()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("manifest thiếu trường \"{k}\""))
    };
    Ok(Manifest {
        version: get("version")?,
        url: get("url")?,
        sha256: get("sha256")?.to_ascii_lowercase(),
        notes: v["notes"].as_str().unwrap_or_default().trim().to_string(),
    })
}

/// So phiên bản dạng x.y.z (số). Trả true nếu `candidate` mới hơn `current`.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches('v')
            .split(['.', '-', '+'])
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let (a, b) = (parse(candidate), parse(current));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

pub(crate) fn fetch_text(url: &str) -> Result<String, String> {
    // Ưu tiên curl.exe (có sẵn trên Windows 10/11, nhanh ~0.3s thay vì 5-8s mở PowerShell).
    let curl_bin = if cfg!(target_os = "windows") { "curl.exe" } else { "curl" };
    let mut cmd = Command::new(curl_bin);
    if let Ok(out) = crate::no_window(&mut cmd)
        .args(["-fsSL", "--connect-timeout", "8", "--max-time", "15", url])
        .output()
    {
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() { "tải manifest thất bại (curl)".into() } else { err });
    }
    #[cfg(target_os = "windows")]
    {
        let script = format!(
            "$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; \
             (Invoke-WebRequest -UseBasicParsing -Uri '{}').Content",
            url.replace('\'', "''")
        );
        let mut cmd = Command::new("powershell");
        let out = crate::no_window(&mut cmd)
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
            .output()
            .map_err(|e| format!("không chạy được PowerShell: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "tải manifest thất bại: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    #[cfg(not(target_os = "windows"))]
    Err("không chạy được curl".into())
}

pub(crate) fn download_file(url: &str, dest: &PathBuf) -> Result<(), String> {
    let curl_bin = if cfg!(target_os = "windows") { "curl.exe" } else { "curl" };
    let mut cmd = Command::new(curl_bin);
    if let Ok(out) = crate::no_window(&mut cmd)
        .args(["-fsSL", "--connect-timeout", "10", "--max-time", "300", "-o"])
        .arg(dest)
        .arg(url)
        .output()
    {
        if out.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() { "tải bản mới thất bại (curl)".into() } else { err });
    }
    #[cfg(target_os = "windows")]
    {
        let script = format!(
            "$ProgressPreference='SilentlyContinue'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; \
             Invoke-WebRequest -UseBasicParsing -Uri '{}' -OutFile '{}'",
            url.replace('\'', "''"),
            dest.to_string_lossy().replace('\'', "''")
        );
        let mut cmd = Command::new("powershell");
        let out = crate::no_window(&mut cmd)
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
            .output()
            .map_err(|e| format!("không chạy được PowerShell: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "tải bản mới thất bại: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        return Ok(());
    }
    #[cfg(not(target_os = "windows"))]
    Err("không chạy được curl".into())
}

pub(crate) fn sha256_file(path: &PathBuf) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("không đọc được file tải về: {e}"))?;
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}


/// Tên file rác cạnh exe sau cập nhật: bản cũ đã rename + bản mới tải tạm.
fn leftover_paths(exe: &Path) -> Vec<PathBuf> {
    let Some(dir) = exe.parent() else { return Vec::new() };
    ["MCGS-Recovery-Tool.old.exe", "MCGS-Recovery-Tool.new.exe"]
        .iter()
        .map(|n| dir.join(n))
        .filter(|p| p != exe)
        .collect()
}

/// Hẹn Windows xóa file lúc khởi động lại máy (MoveFileEx
/// MOVEFILE_DELAY_UNTIL_REBOOT) khi file còn bị khóa không xóa ngay được.
/// Cần quyền ghi registry PendingFileRenameOperations; không có quyền
/// thì bỏ qua, lần mở tool sau sẽ thử xóa lại.
#[cfg(target_os = "windows")]
fn schedule_delete_on_reboot(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
    }
    const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x4;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    unsafe {
        MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
    }
}

/// Dọn .old.exe/.new.exe cạnh exe. Gọi lúc khởi động: bản mới vừa được
/// bản cũ spawn nên bản cũ có thể chưa thoát, file còn khóa -> xóa
/// một lần ngay sẽ thất bại (đây là lỗi v1.1.4 để lại .old.exe).
/// Thử lại trong thread nền ~15 giây; vẫn không được thì hẹn xóa lúc
/// reboot (Windows) và lần mở tool sau tự thử lại.
pub fn cleanup_leftovers() {
    let Ok(exe) = std::env::current_exe() else { return };
    let leftovers = leftover_paths(&exe);
    if leftovers.iter().all(|p| !p.exists()) {
        return;
    }
    std::thread::spawn(move || {
        for _ in 0..30 {
            let mut remaining = false;
            for p in &leftovers {
                if p.exists() && std::fs::remove_file(p).is_err() {
                    remaining = true;
                }
            }
            if !remaining {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        #[cfg(target_os = "windows")]
        for p in &leftovers {
            if p.exists() {
                schedule_delete_on_reboot(p);
            }
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateKind {
    Patch,
    Feature,
}

/// Phân loại bản cập nhật theo SemVer: Vá lỗi (PATCH) vs Tính năng mới (MINOR/MAJOR).
pub fn classify_update(candidate: &str, current: &str) -> Option<UpdateKind> {
    if !is_newer(candidate, current) {
        return None;
    }
    let parse = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches('v')
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let a = parse(candidate);
    let b = parse(current);
    let a0 = *a.first().unwrap_or(&0);
    let b0 = *b.first().unwrap_or(&0);
    let a1 = *a.get(1).unwrap_or(&0);
    let b1 = *b.get(1).unwrap_or(&0);
    if a0 == b0 && a1 == b1 {
        Some(UpdateKind::Patch)
    } else {
        Some(UpdateKind::Feature)
    }
}

/// Kiểm tra ngầm bản cập nhật lúc mở app (timeout ngắn, mất mạng trả None im lặng).
pub fn check_silent() -> Option<(String, UpdateKind, String)> {
    let url = update_manifest_url();
    let curl_bin = if cfg!(target_os = "windows") { "curl.exe" } else { "curl" };
    let mut cmd = Command::new(curl_bin);
    let out = crate::no_window(&mut cmd)
        .args(["-fsSL", "--connect-timeout", "3", "--max-time", "5", &url])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let manifest = parse_manifest(&text).ok()?;
    let kind = classify_update(&manifest.version, env!("CARGO_PKG_VERSION"))?;
    Some((manifest.version, kind, manifest.notes))
}

/// Chạy trong thread nền, log qua channel. Nếu cập nhật thành công:
/// khởi động exe mới rồi thoát tiến trình hiện tại.
pub fn check_and_update(tx: Sender<String>) {
    let log = |s: String| {
        let _ = tx.send(s);
    };
    let url = update_manifest_url();
    log("[OK] Đang kiểm tra cập nhật…".into());
    let text = match fetch_text(&url) {
        Ok(t) => t,
        Err(e) => {
            log(format!("[!!] Không kiểm tra được cập nhật ({e}). Tool vẫn dùng bình thường."));
            return;
        }
    };
    let manifest = match parse_manifest(&text) {
        Ok(m) => m,
        Err(e) => {
            log(format!("[!!] {e}"));
            return;
        }
    };
    let current = env!("CARGO_PKG_VERSION");
    if !is_newer(&manifest.version, current) {
        log(format!("[OK] Đã là bản mới nhất (v{current})."));
        return;
    }
    log(format!(
        "[OK] Có bản mới v{} (đang dùng v{current}). Đang tải…",
        manifest.version
    ));
    if !manifest.notes.is_empty() {
        log(format!("[OK] Ghi chú bản mới: {}", manifest.notes));
    }
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            log(format!("[XX] Không xác định được file tool hiện tại: {e}"));
            return;
        }
    };
    let dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let new_path = dir.join("MCGS-Recovery-Tool.new.exe");
    if let Err(e) = download_file(&manifest.url, &new_path) {
        log(format!("[XX] {e}"));
        let _ = std::fs::remove_file(&new_path);
        return;
    }
    match sha256_file(&new_path) {
        Ok(hash) if hash == manifest.sha256 => {
            log("[OK] SHA-256 khớp, đang thay bản mới…".into());
        }
        Ok(hash) => {
            log(format!(
                "[XX] SHA-256 không khớp (tải về {hash}), đã hủy cập nhật để an toàn."
            ));
            let _ = std::fs::remove_file(&new_path);
            return;
        }
        Err(e) => {
            log(format!("[XX] {e}"));
            let _ = std::fs::remove_file(&new_path);
            return;
        }
    }
    // Thay chính mình: exe đang chạy không ghi đè được nhưng rename được.
    let old_path = dir.join("MCGS-Recovery-Tool.old.exe");
    let _ = std::fs::remove_file(&old_path);
    if let Err(e) = std::fs::rename(&exe, &old_path) {
        log(format!("[XX] Không đổi tên được bản cũ: {e}"));
        let _ = std::fs::remove_file(&new_path);
        return;
    }
    if let Err(e) = std::fs::rename(&new_path, &exe) {
        log(format!("[XX] Không đặt được bản mới: {e}. Đang khôi phục bản cũ…"));
        let _ = std::fs::rename(&old_path, &exe);
        return;
    }
    log(format!("[OK] Đã cập nhật lên v{}. Khởi động lại tool…", manifest.version));
    let mut cmd = Command::new(&exe);
    let _ = crate::no_window(&mut cmd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_parse() {
        let m = parse_manifest(
            r#"{"version":"1.2.0","url":"https://x/y.exe","sha256":"ABCDEF","notes":"fix"}"#,
        )
        .unwrap();
        assert_eq!(m.version, "1.2.0");
        assert_eq!(m.sha256, "abcdef");
        assert!(parse_manifest(r#"{"version":"1.2.0"}"#).is_err());
        assert!(parse_manifest("not json").is_err());
    }

    #[test]
    fn leftovers_beside_exe_not_self() {
        let exe = Path::new("/tmp/tool/MCGS-Recovery-Tool.exe");
        let left = leftover_paths(exe);
        assert_eq!(left.len(), 2);
        assert!(left.iter().all(|p| p != exe));
        assert!(left[0].ends_with("MCGS-Recovery-Tool.old.exe"));
        // Đang chạy chính file .old.exe thì không tự xóa mình.
        let old = Path::new("/tmp/tool/MCGS-Recovery-Tool.old.exe");
        assert!(leftover_paths(old).iter().all(|p| p != old));
    }

    #[test]
    fn version_compare() {
        assert!(is_newer("1.2.0", "1.1.9"));
        assert!(is_newer("v2.0.0", "1.9.9"));
        assert!(is_newer("1.1.1", "1.1.0"));
        assert!(!is_newer("1.1.0", "1.1.0"));
        assert!(!is_newer("1.0.9", "1.1.0"));
    }

    #[test]
    fn classify_update_distinguishes_patch_and_feature() {
        assert_eq!(classify_update("1.3.5", "1.3.4"), Some(UpdateKind::Patch));
        assert_eq!(classify_update("1.4.0", "1.3.4"), Some(UpdateKind::Feature));
        assert_eq!(classify_update("2.0.0", "1.3.4"), Some(UpdateKind::Feature));
        assert_eq!(classify_update("1.3.4", "1.3.4"), None);
        assert_eq!(classify_update("1.3.3", "1.3.4"), None);
    }
}
