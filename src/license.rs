use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub const DEMO_LIMIT: u32 = 3;
const PUBLIC_KEY_HEX: &str = include_str!("license_public_key.txt");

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
}

impl LicenseState {
    pub fn demo_remaining(&self) -> u32 {
        DEMO_LIMIT.saturating_sub(self.demo_used)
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
            if ($ld.DeviceID) {
                Write-Output "$($ld.DeviceID)|$ser|$model"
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

fn state_path() -> PathBuf {
    if let Ok(v)=std::env::var("MCGS_LICENSE_STATE") { return PathBuf::from(v); }
    #[cfg(target_os="windows")]
    if let Ok(v)=std::env::var("APPDATA") { return PathBuf::from(v).join(crate::obf!("MCGSRecovery")).join(crate::obf!("license.json")); }
    if let Ok(v)=std::env::var("XDG_DATA_HOME") { return PathBuf::from(v).join("mcgs-recovery").join("license.json"); }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_|".".into())).join(".local/share/mcgs-recovery/license.json")
}

fn read_json() -> serde_json::Value {
    std::fs::read_to_string(state_path()).ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}))
}
fn write_json(v:&serde_json::Value) {
    let p=state_path();
    if let Some(parent)=p.parent() { let _=std::fs::create_dir_all(parent); }
    let _=std::fs::write(p, serde_json::to_string_pretty(v).unwrap_or_default());
}

/// Chuẩn hoá key khách dán vào: bỏ mọi khoảng trắng/xuống dòng/tab
/// (key hay bị ngắt dòng khi copy qua chat/email) và dấu ngoặc kép
/// bao quanh nếu có. Không đổi nội dung key.
pub fn normalize_key(key:&str) -> String {
    key.chars().filter(|c| !c.is_whitespace() && *c!='"' && *c!='\'').collect()
}

pub fn verify_key(key:&str, expected_machine:&str) -> Result<(),String> {
    let normalized=normalize_key(key);
    if normalized.is_empty() { return Err("Chưa nhập key. Dán key dạng MCGS1... vào ô key rồi bấm Kích hoạt.".into()); }
    if !normalized.starts_with(&crate::obf!("MCGS1.")) {
        return Err("Key thiếu tiền tố MCGS1. — copy lại nguyên key được cấp (bắt đầu bằng MCGS1.) rồi dán lại.".into());
    }
    let parts:Vec<&str>=normalized.split('.').collect();
    if parts.len()!=3 {
        return Err(format!("Key bị cắt cụt hoặc thừa đoạn (có {} đoạn, cần 3 đoạn ngăn bởi dấu chấm). Copy lại nguyên key, đừng để sót phần cuối.", parts.len()));
    }
    if parts[1].len()<20 || parts[2].len()<40 {
        return Err("Key quá ngắn, có vẻ bị cắt cụt khi copy. Copy lại nguyên key rồi dán lại.".into());
    }
    let payload=b64url_decode(parts[1]).ok_or("Key hỏng ở đoạn giữa (payload) — có ký tự lạ, copy lại nguyên key.")?;
    let sig_bytes=b64url_decode(parts[2]).ok_or("Key hỏng ở đoạn cuối (chữ ký) — có ký tự lạ, copy lại nguyên key.")?;
    let pub_bytes=unhex(PUBLIC_KEY_HEX).ok_or("App chưa được build với khóa công khai")?;
    if pub_bytes.len()!=32 || pub_bytes.iter().all(|b|*b==0) { return Err("App chưa được build với khóa công khai".into()); }
    let vk=VerifyingKey::from_bytes(pub_bytes.as_slice().try_into().unwrap()).map_err(|_|"Khóa công khai hỏng")?;
    let sig=Signature::from_slice(&sig_bytes).map_err(|_|"Chữ ký key hỏng")?;
    vk.verify(&payload,&sig).map_err(|_|"Key không hợp lệ".to_string())?;
    let v:serde_json::Value=serde_json::from_slice(&payload).map_err(|_|"Payload key hỏng")?;
    if v["product"]!=crate::obf!("mcgs-recovery") { return Err("Key không dành cho sản phẩm này".into()); }
    if v["machine"].as_str().unwrap_or_default().to_uppercase()!=expected_machine.to_uppercase() {
        return Err("Key không khớp mã máy này".into());
    }
    Ok(())
}

pub fn load_state() -> LicenseState {
    let mid = machine_id();
    let v = read_json();
    let demo_used = v["demo_used"].as_u64().unwrap_or(0) as u32;
    let machine_ok = v["license_key"]
        .as_str()
        .map(|k| verify_key(k, &mid).is_ok())
        .unwrap_or(false)
        || detect_beside_exe_license(&mid);
    let active_via_usb = if machine_ok {
        None
    } else {
        detect_usb_license()
    };
    let full = machine_ok || active_via_usb.is_some();
    LicenseState { machine_id: mid, demo_used, full, active_via_usb }
}

/// Kích hoạt tự động: khớp Mã máy -> lưu vào máy; khớp USB đang cắm ->
/// tự ghi `mcgs-license.key` lên đúng ổ USB đó để cắm máy nào cũng chạy!
pub fn activate(key: &str) -> Result<LicenseState, String> {
    let mut st = load_state();
    let norm = normalize_key(key);
    if verify_key(&norm, &st.machine_id).is_ok() {
        let mut v = read_json();
        v["license_key"] = serde_json::Value::String(norm);
        v["demo_used"] = serde_json::json!(st.demo_used);
        write_json(&v);
        st.full = true;
        return Ok(st);
    }
    // Thử khớp với các USB đang cắm trên máy
    for u in list_usb_drives() {
        if let Some(uid) = &u.usb_id {
            if verify_key(&norm, uid).is_ok() {
                let key_path = PathBuf::from(format!("{}\\", u.drive)).join("mcgs-license.key");
                std::fs::write(&key_path, &norm)
                    .map_err(|e| format!("Key hợp lệ cho USB {} nhưng không ghi được file lên USB: {e}", u.drive))?;
                st.full = true;
                st.active_via_usb = Some(format!("{} ({})", u.drive, uid));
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
// Cài đặt chung lưu cùng license.json: thư mục xuất đã chọn (nhớ
// một lần), lựa chọn "không hỏi lại" của modal locale.

pub fn get_setting(key: &str) -> Option<serde_json::Value> {
    read_json().get(key).cloned()
}

pub fn set_setting(key: &str, value: serde_json::Value) {
    let mut v = read_json();
    v[key] = value;
    write_json(&v);
}

/// Thư mục cấu hình (%APPDATA%\MCGSRecovery trên Windows).
pub fn config_dir() -> PathBuf {
    state_path()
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
