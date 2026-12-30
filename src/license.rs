use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub const DEMO_LIMIT: u32 = 3;
const PUBLIC_KEY_HEX: &str = include_str!("license_public_key.txt");

fn license_api_url() -> String {
    crate::obf!("https://mcgs-license.hoangsang998.workers.dev/activate")
}

fn bind_usb_api_url() -> String {
    crate::obf!("https://mcgs-license.hoangsang998.workers.dev/bind-usb")
}

#[cfg(target_os = "windows")]
mod dpapi {
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut std::ffi::c_void,
            p_prompt_struct: *mut std::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut std::ffi::c_void,
            p_prompt_struct: *mut std::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    const ENTROPY: &[u8] = b"MCGS-REC-DPAPI-V1";

    pub fn protect(plain: &[u8]) -> Option<Vec<u8>> {
        let mut inp = plain.to_vec();
        let mut ent = ENTROPY.to_vec();
        let blob_in = DataBlob {
            cb_data: inp.len() as u32,
            pb_data: inp.as_mut_ptr(),
        };
        let blob_ent = DataBlob {
            cb_data: ent.len() as u32,
            pb_data: ent.as_mut_ptr(),
        };
        let mut blob_out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &blob_in,
                ptr::null(),
                &blob_ent,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut blob_out,
            )
        };
        if ok == 0 || blob_out.pb_data.is_null() {
            return None;
        }
        let res = unsafe {
            std::slice::from_raw_parts(blob_out.pb_data, blob_out.cb_data as usize).to_vec()
        };
        unsafe {
            LocalFree(blob_out.pb_data as *mut std::ffi::c_void);
        }
        Some(res)
    }

    pub fn unprotect(cipher: &[u8]) -> Option<Vec<u8>> {
        let mut inp = cipher.to_vec();
        let mut ent = ENTROPY.to_vec();
        let blob_in = DataBlob {
            cb_data: inp.len() as u32,
            pb_data: inp.as_mut_ptr(),
        };
        let blob_ent = DataBlob {
            cb_data: ent.len() as u32,
            pb_data: ent.as_mut_ptr(),
        };
        let mut blob_out = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &blob_in,
                ptr::null_mut(),
                &blob_ent,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut blob_out,
            )
        };
        if ok == 0 || blob_out.pb_data.is_null() {
            return None;
        }
        let res = unsafe {
            std::slice::from_raw_parts(blob_out.pb_data, blob_out.cb_data as usize).to_vec()
        };
        unsafe {
            LocalFree(blob_out.pb_data as *mut std::ffi::c_void);
        }
        Some(res)
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct UsbDriveInfo {
    pub drive: String,
    pub model: String,
    pub usb_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct LicenseState {
    pub machine_id: String,
    pub demo_used: u32,
    pub full: bool,
    pub active_via_usb: Option<String>,
    pub expires_unix: u64,
    pub offline_until: u64,
    pub short_key: Option<String>,
}

impl LicenseState {
    pub fn demo_remaining(&self) -> u32 {
        DEMO_LIMIT.saturating_sub(self.demo_used)
    }

    pub fn days_remaining(&self) -> Option<u64> {
        if self.expires_unix == 0 {
            return None;
        }
        let now = now_unix();
        Some(self.expires_unix.saturating_sub(now) / 86400)
    }
}

/// Chuẩn hóa Serial phần cứng USB để đồng nhất giữa các đời Windows và cổng USB:
/// cắt hậu tố `&0`/`&1`, bỏ khoảng trắng/ký tự đặc biệt, viết HOA.
/// Trả về None nếu serial rỗng, ngắn < 6 ký tự hoặc toàn 1 ký tự lặp (USB no-name).
pub fn normalize_usb_serial(raw: &str) -> Option<String> {
    let head = raw.trim().split('&').next().unwrap_or("").trim();
    let clean: String = head
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.len() < 6 {
        return None;
    }
    let first = clean.as_bytes()[0];
    if clean.bytes().all(|b| b == first) {
        return None;
    }
    Some(clean)
}

pub fn usb_id_from_serial(raw: &str) -> Option<String> {
    let norm = normalize_usb_serial(raw)?;
    let digest = Sha256::digest(format!("MCGS-RECOVERY-USB-V1|{norm}").as_bytes());
    let h = hex(&digest[..10]);
    Some(format!("USB-{}-{}-{}-{}", &h[0..5], &h[5..10], &h[10..15], &h[15..20]))
}

/// Quét các ổ USB Flash đang cắm trên Windows (đọc Serial phần cứng + ký tự ổ đĩa).
pub fn list_usb_drives() -> Vec<UsbDriveInfo> {
    #[cfg(target_os = "windows")]
    {
        let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$seen = @{}
Get-Disk | Where-Object { $_.BusType -eq 'USB' } | ForEach-Object {
    $disk = $_
    $ser = if ($disk.SerialNumber) { $disk.SerialNumber.Trim() } else { '' }
    $model = if ($disk.FriendlyName) { $disk.FriendlyName.Trim() } else { 'USB Drive' }
    Get-Partition -DiskNumber $disk.Number | Where-Object { $_.DriveLetter } | ForEach-Object {
        $drv = "$($_.DriveLetter):"
        if (-not $seen.ContainsKey($drv)) {
            $seen[$drv] = $true
            Write-Output "$drv|$ser|$model"
        }
    }
}
if ($seen.Count -eq 0) {
    Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' } | ForEach-Object {
        $d = $_
        $ser = if ($d.SerialNumber) { $d.SerialNumber.Trim() } else { '' }
        if (-not $ser -and $d.PNPDeviceID) {
            $parts = $d.PNPDeviceID -split '\\'
            if ($parts.Length -ge 3) { $ser = $parts[2] }
        }
        $model = if ($d.Model) { $d.Model.Trim() } else { 'USB Drive' }
        $parts = Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition
        foreach ($p in $parts) {
            $lds = Get-CimAssociatedInstance -InputObject $p -ResultClassName Win32_LogicalDisk
            foreach ($ld in $lds) {
                if ($ld.DeviceID -and -not $seen.ContainsKey($ld.DeviceID)) {
                    $seen[$ld.DeviceID] = $true
                    Write-Output "$($ld.DeviceID)|$ser|$model"
                }
            }
        }
    }
}
"#;
        let mut cmd = std::process::Command::new("powershell");
        crate::no_window(&mut cmd);
        if let Ok(out) = cmd.args(["-NoProfile", "-Command", script]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut result = Vec::new();
            for line in text.lines() {
                let mut cols = line.splitn(3, '|');
                let drive = cols.next().unwrap_or("").trim().to_string();
                let ser = cols.next().unwrap_or("").trim();
                let model = cols.next().unwrap_or("USB Drive").trim().to_string();
                if drive.is_empty() { continue; }
                let usb_id = usb_id_from_serial(ser);
                result.push(UsbDriveInfo { drive, model, usb_id });
            }
            return result;
        }
    }
    Vec::new()
}

/// Kiểm tra nhanh xem có ổ USB nào đang cắm chứa `mcgs-license.key` hợp lệ không.
fn detect_usb_license() -> Option<String> {
    for u in list_usb_drives() {
        let Some(uid) = u.usb_id else { continue };
        let key_path = PathBuf::from(format!("{}\\", u.drive)).join("mcgs-license.key");
        if let Ok(raw) = std::fs::read_to_string(&key_path) {
            if verify_key(&raw, &uid).is_ok() {
                return Some(format!("{} ({})", u.drive, uid));
            }
        }
    }
    None
}

/// Kiểm tra file `mcgs-license.key` đặt cạnh file .exe (khách chỉ cần thả file là chạy).
fn detect_beside_exe_license(mid: &str) -> bool {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let key_path = dir.join("mcgs-license.key");
            if let Ok(raw) = std::fs::read_to_string(&key_path) {
                if verify_key(&raw, mid).is_ok() {
                    return true;
                }
            }
        }
    }
    false
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}
fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 { return None; }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).ok()).collect()
}
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in s.bytes() {
        vals.push(match c {
            b'A'..=b'Z' => c-b'A', b'a'..=b'z' => c-b'a'+26,
            b'0'..=b'9' => c-b'0'+52, b'-' => 62, b'_' => 63,
            b'=' => break, _ => return None,
        });
    }
    let mut out=Vec::new(); let mut acc=0u32; let mut nbits=0;
    for v in vals { acc=(acc<<6)|v as u32; nbits+=6; if nbits>=8 { nbits-=8; out.push((acc>>nbits) as u8); } }
    Some(out)
}

fn raw_machine_seed() -> String {
    #[cfg(target_os="windows")]
    {
        let mut cmd = std::process::Command::new("reg");
        crate::no_window(&mut cmd);
        if let Ok(out)=cmd.args(["query",r"HKLM\SOFTWARE\Microsoft\Cryptography","/v","MachineGuid"]).output() {
            let text=String::from_utf8_lossy(&out.stdout);
            if let Some(line)=text.lines().find(|l| l.contains("MachineGuid")) {
                if let Some(v)=line.split_whitespace().last() { return v.to_string(); }
            }
        }
    }
    #[cfg(target_os="linux")]
    if let Ok(v)=std::fs::read_to_string("/etc/machine-id") { return v.trim().to_string(); }
    format!("{}-{}", std::env::var("COMPUTERNAME").or_else(|_|std::env::var("HOSTNAME")).unwrap_or_default(),
            std::env::var("USERNAME").or_else(|_|std::env::var("USER")).unwrap_or_default())
}

pub fn machine_id() -> String {
    if let Ok(v)=std::env::var("MCGS_MACHINE_ID_OVERRIDE") { if !v.trim().is_empty() { return v.trim().to_uppercase(); } }
    let digest=Sha256::digest(format!("MCGS-RECOVERY-V1|{}",raw_machine_seed()).as_bytes());
    let h=hex(&digest[..10]);
    format!("{}-{}-{}-{}",&h[0..5],&h[5..10],&h[10..15],&h[15..20])
}

fn legacy_state_path() -> PathBuf {
    if let Ok(v) = std::env::var("MCGS_LICENSE_STATE") {
        return PathBuf::from(v);
    }
    #[cfg(target_os = "windows")]
    if let Ok(v) = std::env::var("APPDATA") {
        return PathBuf::from(v)
            .join(crate::obf!("MCGSRecovery"))
            .join(crate::obf!("license.json"));
    }
    if let Ok(v) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(v).join("mcgs-recovery").join("license.json");
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
        .join(".local/share/mcgs-recovery/license.json")
}

fn secret_path() -> PathBuf {
    if let Ok(v) = std::env::var("MCGS_LICENSE_STATE") {
        return PathBuf::from(v).with_extension("dat");
    }
    legacy_state_path().with_file_name(crate::obf!("license.dat"))
}

fn settings_path() -> PathBuf {
    if let Ok(v) = std::env::var("MCGS_LICENSE_STATE") {
        return PathBuf::from(v).with_file_name("settings.json");
    }
    legacy_state_path().with_file_name("settings.json")
}

fn migrate_legacy_if_needed() {
    let legacy = legacy_state_path();
    if !legacy.exists() {
        return;
    }
    let Ok(raw) = std::fs::read_to_string(&legacy) else {
        return;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    let Some(obj) = v.as_object() else {
        return;
    };
    let mut sec = serde_json::Map::new();
    let mut cfg = read_settings_raw();
    for (k, val) in obj {
        if matches!(k.as_str(), "license_key" | "short_key" | "demo_used") {
            sec.insert(k.clone(), val.clone());
        } else if let Some(m) = cfg.as_object_mut() {
            m.entry(k.clone()).or_insert_with(|| val.clone());
        }
    }
    if !sec.is_empty() && !secret_path().exists() {
        write_secret(&serde_json::Value::Object(sec));
    }
    if cfg.as_object().is_some_and(|m| !m.is_empty()) {
        write_settings_raw(&cfg);
    }
    let _ = std::fs::remove_file(&legacy);
}

fn read_secret() -> serde_json::Value {
    migrate_legacy_if_needed();
    let Ok(bytes) = std::fs::read(secret_path()) else {
        return serde_json::json!({});
    };
    #[cfg(target_os = "windows")]
    let plain = match dpapi::unprotect(&bytes) {
        Some(p) => p,
        None => return serde_json::json!({}),
    };
    #[cfg(not(target_os = "windows"))]
    let plain = bytes;
    serde_json::from_slice(&plain).unwrap_or_else(|_| serde_json::json!({}))
}

fn write_secret(v: &serde_json::Value) {
    let p = secret_path();
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(plain) = serde_json::to_vec(v) else {
        return;
    };
    #[cfg(target_os = "windows")]
    let data = match dpapi::protect(&plain) {
        Some(c) => c,
        None => return,
    };
    #[cfg(not(target_os = "windows"))]
    let data = plain;
    let _ = std::fs::write(p, data);
}

fn read_settings_raw() -> serde_json::Value {
    std::fs::read_to_string(settings_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}))
}

fn write_settings_raw(v: &serde_json::Value) {
    let p = settings_path();
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(p, serde_json::to_string_pretty(v).unwrap_or_default());
}

fn read_json() -> serde_json::Value {
    read_secret()
}
fn write_json(v: &serde_json::Value) {
    write_secret(v);
}

/// Chuẩn hoá key khách dán vào: bỏ mọi khoảng trắng/xuống dòng/tab
/// (key hay bị ngắt dòng khi copy qua chat/email) và dấu ngoặc kép
/// bao quanh nếu có. Không đổi nội dung key.
pub fn normalize_key(key:&str) -> String {
    key.chars().filter(|c| !c.is_whitespace() && *c!='"' && *c!='\'').collect()
}

pub fn is_short_key(key: &str) -> bool {
    let norm = normalize_key(key).to_ascii_uppercase();
    norm.starts_with("MCGS-") && norm.len() >= 14
}

/// Kiểm tra key Ed25519 và trả về (expires_unix, offline_until, short_key).
pub fn verify_key_meta(key: &str, expected_machine: &str) -> Result<(u64, u64, Option<String>), String> {
    let normalized = normalize_key(key);
    if normalized.is_empty() { return Err("Chưa nhập key. Nhập mã dạng MCGS-XXXX-XXXX-XXXX hoặc key MCGS1... rồi bấm Kích hoạt.".into()); }
    if !normalized.starts_with(&crate::obf!("MCGS1.")) {
        return Err("Key thiếu tiền tố MCGS1. — kiểm tra lại mã key rồi dán lại.".into());
    }
    let parts: Vec<&str> = normalized.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("Key bị cắt cụt hoặc thừa đoạn (có {} đoạn, cần 3 đoạn ngăn bởi dấu chấm). Copy lại nguyên key, đừng để sót phần cuối.", parts.len()));
    }
    if parts[1].len() < 20 || parts[2].len() < 40 {
        return Err("Key quá ngắn, có vẻ bị cắt cụt khi copy. Copy lại nguyên key rồi dán lại.".into());
    }
    let payload = b64url_decode(parts[1]).ok_or("Key hỏng ở đoạn giữa (payload) — có ký tự lạ, copy lại nguyên key.")?;
    let sig_bytes = b64url_decode(parts[2]).ok_or("Key hỏng ở đoạn cuối (chữ ký) — có ký tự lạ, copy lại nguyên key.")?;
    let pub_bytes = unhex(PUBLIC_KEY_HEX).ok_or("App chưa được build với khóa công khai")?;
    if pub_bytes.len() != 32 || pub_bytes.iter().all(|b| *b == 0) { return Err("App chưa được build với khóa công khai".into()); }
    let vk = VerifyingKey::from_bytes(pub_bytes.as_slice().try_into().unwrap()).map_err(|_| "Khóa công khai hỏng")?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| "Chữ ký key hỏng")?;
    vk.verify(&payload, &sig).map_err(|_| "Key không hợp lệ".to_string())?;
    let v: serde_json::Value = serde_json::from_slice(&payload).map_err(|_| "Payload key hỏng")?;
    if v["product"] != crate::obf!("mcgs-recovery") { return Err("Key không dành cho sản phẩm này".into()); }
    if v["machine"].as_str().unwrap_or_default().to_uppercase() != expected_machine.to_uppercase() {
        return Err("Key không khớp mã máy này".into());
    }
    let now = now_unix();
    let expires_unix = v["expires_unix"].as_u64().unwrap_or(0);
    let offline_until = v["offline_until"].as_u64().unwrap_or(0);
    if expires_unix > 0 && now > expires_unix {
        return Err("Bản quyền đã hết hạn sử dụng. Liên hệ người bán để gia hạn.".into());
    }
    if offline_until > 0 && now > offline_until {
        return Err("Quá 30 ngày chưa kết nối mạng để xác thực. Vui lòng kết nối Internet rồi bấm Kích hoạt lại.".into());
    }
    let short_key = v["short_key"].as_str().map(String::from);
    Ok((expires_unix, offline_until, short_key))
}

pub fn verify_key(key: &str, expected_machine: &str) -> Result<(), String> {
    verify_key_meta(key, expected_machine).map(|_| ())
}

fn post_license_api(url: &str, body: &str) -> Result<String, String> {
    let mut cmd = std::process::Command::new(if cfg!(target_os = "windows") { "curl.exe" } else { "curl" });
    crate::no_window(&mut cmd);
    let out = cmd
        .args([
            "-sS",
            "-m",
            "15",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-raw",
            body,
            url,
        ])
        .output()
        .map_err(|e| format!("Không gọi được curl để kết nối máy chủ bản quyền: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("Không kết nối được máy chủ bản quyền ({err}). Kiểm tra Internet rồi thử lại."));
    }
    let v: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| format!("Phản hồi máy chủ bản quyền không hợp lệ: {}", &text[..text.len().min(120)]))?;
    if let Some(tok) = v["token"].as_str() {
        return Ok(tok.to_string());
    }
    let msg = v["error"].as_str().unwrap_or("Yêu cầu bản quyền online thất bại.");
    Err(msg.to_string())
}

fn activate_online(short_key: &str, machine_id: &str) -> Result<String, String> {
    let body = serde_json::json!({
        "key": short_key.to_ascii_uppercase(),
        "machine_id": machine_id.to_ascii_uppercase(),
    })
    .to_string();
    post_license_api(&license_api_url(), &body)
}

/// Gọi Worker `/bind-usb` bằng `short_key` đang kích hoạt, ký key offline gắn cứng
/// với `usb_id` và ghi thẳng thành `<drive>\mcgs-license.key`.
pub fn bind_usb_online(short_key: &str, drive: &str, usb_id: &str) -> Result<PathBuf, String> {
    let sk = normalize_key(short_key).to_ascii_uppercase();
    if !is_short_key(&sk) {
        return Err("Chưa có mã bản quyền online (MCGS-...) để cấp khóa USB.".into());
    }
    let body = serde_json::json!({
        "key": sk,
        "usb_id": usb_id.to_ascii_uppercase(),
    })
    .to_string();
    let token = post_license_api(&bind_usb_api_url(), &body)?;
    verify_key_meta(&token, usb_id)?;
    let key_path = PathBuf::from(format!("{drive}\\")).join("mcgs-license.key");
    std::fs::write(&key_path, &token)
        .map_err(|e| format!("Không ghi được file lên USB {drive}: {e}"))?;
    Ok(key_path)
}

pub fn load_state() -> LicenseState {
    let mid = machine_id();
    let v = read_json();
    let demo_used = v["demo_used"].as_u64().unwrap_or(0) as u32;
    let saved_short = v["short_key"].as_str().map(String::from);

    if let Some(k) = v["license_key"].as_str() {
        if let Ok((exp, off, sk)) = verify_key_meta(k, &mid) {
            return LicenseState {
                machine_id: mid,
                demo_used,
                full: true,
                active_via_usb: None,
                expires_unix: exp,
                offline_until: off,
                short_key: sk.or(saved_short),
            };
        }
    }
    if detect_beside_exe_license(&mid) {
        return LicenseState {
            machine_id: mid,
            demo_used,
            full: true,
            active_via_usb: None,
            expires_unix: 0,
            offline_until: 0,
            short_key: saved_short,
        };
    }
    let active_via_usb = detect_usb_license();
    let full = active_via_usb.is_some();
    LicenseState {
        machine_id: mid,
        demo_used,
        full,
        active_via_usb,
        expires_unix: 0,
        offline_until: 0,
        short_key: saved_short,
    }
}

/// Tự động gia hạn ngầm hạn offline 30 ngày trong thread nền khi có Internet.
pub fn spawn_background_refresh() {
    let v = read_json();
    let Some(sk) = v["short_key"].as_str().map(String::from) else { return };
    if sk.is_empty() { return; }
    let mid = machine_id();
    std::thread::spawn(move || {
        if let Ok(token) = activate_online(&sk, &mid) {
            if verify_key_meta(&token, &mid).is_ok() {
                let mut cur = read_json();
                cur["license_key"] = serde_json::Value::String(token);
                cur["short_key"] = serde_json::Value::String(sk);
                write_json(&cur);
            }
        }
    });
}

/// Kích hoạt tự động:
/// 1) Nếu là mã ngắn `MCGS-XXXX-XXXX-XXXX`: gọi server Cloudflare Workers để kích hoạt/chuyển máy.
/// 2) Nếu là key `MCGS1...` khớp Mã máy: lưu vào máy.
/// 3) Nếu là key `MCGS1...` khớp USB đang cắm: tự ghi `mcgs-license.key` lên ổ USB đó.
pub fn activate(key: &str) -> Result<LicenseState, String> {
    let mut st = load_state();
    let norm = normalize_key(key);
    if is_short_key(&norm) {
        let sk = norm.to_ascii_uppercase();
        let token = activate_online(&sk, &st.machine_id)?;
        let (exp, off, _) = verify_key_meta(&token, &st.machine_id)?;
        let mut v = read_json();
        v["license_key"] = serde_json::Value::String(token);
        v["short_key"] = serde_json::Value::String(sk.clone());
        v["demo_used"] = serde_json::json!(st.demo_used);
        write_json(&v);
        st.full = true;
        st.expires_unix = exp;
        st.offline_until = off;
        st.short_key = Some(sk);
        return Ok(st);
    }
    if let Ok((exp, off, sk)) = verify_key_meta(&norm, &st.machine_id) {
        let mut v = read_json();
        v["license_key"] = serde_json::Value::String(norm);
        if let Some(ref s) = sk {
            v["short_key"] = serde_json::Value::String(s.clone());
        }
        v["demo_used"] = serde_json::json!(st.demo_used);
        write_json(&v);
        st.full = true;
        st.expires_unix = exp;
        st.offline_until = off;
        st.short_key = sk;
        return Ok(st);
    }
    // Thử khớp với các USB đang cắm trên máy
    for u in list_usb_drives() {
        if let Some(uid) = &u.usb_id {
            if let Ok((exp, off, sk)) = verify_key_meta(&norm, uid) {
                let key_path = PathBuf::from(format!("{}\\", u.drive)).join("mcgs-license.key");
                std::fs::write(&key_path, &norm)
                    .map_err(|e| format!("Key hợp lệ cho USB {} nhưng không ghi được file lên USB: {e}", u.drive))?;
                st.full = true;
                st.active_via_usb = Some(format!("{} ({})", u.drive, uid));
                st.expires_unix = exp;
                st.offline_until = off;
                st.short_key = sk;
                return Ok(st);
            }
        }
    }
    // Trả về lỗi chi tiết nhất từ verify_key
    verify_key(&norm, &st.machine_id)?;
    unreachable!()
}

/// Kích hoạt bằng chọn trực tiếp file `.key` (1 chạm, không cần copy/paste).
pub fn activate_from_file(path: &std::path::Path) -> Result<LicenseState, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("Không đọc được file key: {e}"))?;
    activate(&raw)
}

pub fn record_demo_success() -> LicenseState {
    let mut st=load_state();
    if !st.full {
        st.demo_used=st.demo_used.saturating_add(1);
        let mut v=read_json();
        v["demo_used"]=serde_json::json!(st.demo_used);
        write_json(&v);
    }
    st
}


// ---------------------------------------------------------- settings
// Cài đặt giao diện/đường dẫn lưu riêng ở settings.json (không chứa key).

pub fn get_setting(key: &str) -> Option<serde_json::Value> {
    migrate_legacy_if_needed();
    read_settings_raw().get(key).cloned()
}

pub fn set_setting(key: &str, value: serde_json::Value) {
    migrate_legacy_if_needed();
    let mut v = read_settings_raw();
    v[key] = value;
    write_settings_raw(&v);
}

/// Thư mục cấu hình (%APPDATA%\MCGSRecovery trên Windows).
pub fn config_dir() -> PathBuf {
    legacy_state_path()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalize_strips_whitespace_newlines_quotes() {
        assert_eq!(normalize_key("  \"MCGS1.abc\n def\r\n.ghi\" "), "MCGS1.abcdef.ghi");
    }
    #[test]
    fn verify_key_error_messages() {
        assert!(verify_key("", "AAAA").unwrap_err().contains("Chưa nhập"));
        assert!(verify_key("abc.def.ghi", "AAAA").unwrap_err().contains("thiếu tiền tố MCGS1"));
        assert!(verify_key("MCGS1.onlytwo", "AAAA").unwrap_err().contains("cắt cụt"));
        assert!(verify_key("MCGS1.a.b", "AAAA").unwrap_err().contains("quá ngắn"));
    }
    #[test]
    fn usb_serial_normalization_and_validation() {
        assert_eq!(normalize_usb_serial("  4C53000123456789&0 "), Some("4C53000123456789".into()));
        assert_eq!(normalize_usb_serial("00000000"), None);
        assert_eq!(normalize_usb_serial("123"), None);
        let id1 = usb_id_from_serial("4C53000123456789&0").unwrap();
        let id2 = usb_id_from_serial("4c53000123456789").unwrap();
        assert_eq!(id1, id2);
        assert!(id1.starts_with("USB-"));
    }
}
