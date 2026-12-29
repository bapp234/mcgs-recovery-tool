use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub const DEMO_LIMIT: u32 = 3;
const PUBLIC_KEY_HEX: &str = include_str!("license_public_key.txt");

#[derive(Clone, Debug)]
pub struct LicenseState {
    pub machine_id: String,
    pub demo_used: u32,
    pub full: bool,
}

impl LicenseState {
    pub fn demo_remaining(&self) -> u32 {
        DEMO_LIMIT.saturating_sub(self.demo_used)
    }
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
    let mid=machine_id();
    let v=read_json();
    let demo_used=v["demo_used"].as_u64().unwrap_or(0) as u32;
    let full=v["license_key"].as_str().map(|k| verify_key(k,&mid).is_ok()).unwrap_or(false);
    LicenseState{machine_id:mid,demo_used,full}
}

pub fn activate(key:&str) -> Result<LicenseState,String> {
    let mut st=load_state();
    verify_key(key,&st.machine_id)?;
    let mut v=read_json();
    v["license_key"]=serde_json::Value::String(normalize_key(key));
    v["demo_used"]=serde_json::json!(st.demo_used);
    write_json(&v);
    st.full=true;
    Ok(st)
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
}
