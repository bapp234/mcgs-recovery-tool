//! Runtime portable nhúng trong exe: Python embeddable chính thức +
//! Eclipse Temurin JRE + McgsJetAssembler*.class biên dịch sẵn.
//! Khách không cần cài Python/JDK, không cần PATH. Lần đầu chạy,
//! runtime.zip được giải nén ra thư mục ASCII an toàn (javac/java đọc
//! filename theo codepage hệ thống nên đường dẫn phải ASCII).

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

static RUNTIME_ZIP: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/runtime.zip"));

pub struct Runtime {
    pub python: PathBuf,
    pub java: PathBuf,
    /// Thư mục chứa McgsJetAssembler*.class nếu runtime.zip còn đóng
    /// kèm (bản cũ). Bản mới: class nằm mã hóa trong core.pack.
    pub classes: Option<PathBuf>,
}

pub fn embedded() -> bool {
    !RUNTIME_ZIP.is_empty()
}

fn zip_sha256() -> String {
    let mut h = Sha256::new();
    h.update(RUNTIME_ZIP);
    format!("{:x}", h.finalize())
}

fn is_ascii_path(path: &Path) -> bool {
    path.to_string_lossy().is_ascii()
}

fn runtime_base_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            let p = PathBuf::from(pd).join("MCGSRecovery");
            if is_ascii_path(&p) {
                return p;
            }
        }
        return PathBuf::from("C:\\ProgramData\\MCGSRecovery");
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::temp_dir().join("mcgs-recovery")
    }
}

fn cleanup_old_runtimes(parent: &Path, keep_name: &str) {
    let Ok(rd) = std::fs::read_dir(parent) else { return };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("mcgs-recovery-runtime-") && name != keep_name {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn candidates(hash12: &str) -> Vec<PathBuf> {
    let name = format!(
        "mcgs-recovery-runtime-{}-{}",
        env!("CARGO_PKG_VERSION"),
        hash12
    );
    let mut out = Vec::new();
    #[cfg(target_os = "windows")]
    {
        out.push(runtime_base_dir().join(&name));
        if let Ok(drive) = std::env::var("SystemDrive") {
            out.push(PathBuf::from(format!("{drive}\\")).join(&name));
        }
        out.push(PathBuf::from("C:\\").join(&name));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                out.push(dir.join(&name));
            }
        }
    }
    out.push(std::env::temp_dir().join(&name));
    out
}

fn runtime_in(dir: &Path) -> Option<Runtime> {
    let python = dir.join("python").join(if cfg!(windows) {
        "python.exe"
    } else {
        "python3"
    });
    let java = dir.join("jre").join("bin").join(if cfg!(windows) {
        "java.exe"
    } else {
        "java"
    });
    let classes = dir.join("classes");
    if python.exists() && java.exists() {
        Some(Runtime {
            python,
            java,
            // Cần cả class nội bộ $*.class (lỗi v1.1.2 thiếu $1).
            classes: (classes.join("McgsJetAssembler.class").exists()
                && std::fs::read_dir(&classes).is_ok_and(|rd| {
                    rd.filter_map(|e| e.ok()).any(|e| {
                        let n = e.file_name().to_string_lossy().into_owned();
                        n.starts_with("McgsJetAssembler$") && n.ends_with(".class")
                    })
                }))
            .then_some(classes),
        })
    } else {
        None
    }
}

/// Giải nén ZIP tối giản (store + deflate, đọc central directory nên
/// chịu được data descriptor của .NET Compress-Archive/ZipArchive).
fn extract_zip(bytes: &[u8], dest: &Path) -> std::io::Result<()> {
    extract_zip_into(bytes, dest, true).map(|_| ())
}

/// Đọc toàn bộ file trong archive zip vào bộ nhớ (chỉ đọc, không giải nén ra đĩa).
pub fn read_zip_entries(bytes: &[u8]) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    fn z_u16le(b: &[u8], o: usize) -> std::io::Result<u16> {
        b.get(o..o + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "zip"))
    }
    fn z_u32le(b: &[u8], o: usize) -> std::io::Result<u32> {
        b.get(o..o + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "zip"))
    }
    let err = |msg: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, msg);
    let mut eocd = None;
    if bytes.len() >= 22 {
        for i in (0..=bytes.len() - 22).rev() {
            if &bytes[i..i + 4] == b"PK\x05\x06" {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or_else(|| err("không phải file zip"))?;
    let count = z_u16le(bytes, eocd + 10)? as usize;
    let mut pos = z_u32le(bytes, eocd + 16)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if bytes.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return Err(err("central directory hỏng"));
        }
        let method = z_u16le(bytes, pos + 10)?;
        let comp_size = z_u32le(bytes, pos + 20)? as usize;
        let name_len = z_u16le(bytes, pos + 28)? as usize;
        let extra_len = z_u16le(bytes, pos + 30)? as usize;
        let comment_len = z_u16le(bytes, pos + 32)? as usize;
        let local_off = z_u32le(bytes, pos + 42)? as usize;
        let name = String::from_utf8_lossy(
            bytes
                .get(pos + 46..pos + 46 + name_len)
                .ok_or_else(|| err("zip truncated"))?,
        )
        .replace('\\', "/");
        pos += 46 + name_len + extra_len + comment_len;
        if name.ends_with('/') {
            continue;
        }
        if name.split('/').any(|p| p == ".." || p.is_empty()) || name.starts_with('/') {
            return Err(err("đường dẫn zip không an toàn"));
        }
        if bytes.get(local_off..local_off + 4) != Some(b"PK\x03\x04") {
            return Err(err("local header hỏng"));
        }
        let lname = z_u16le(bytes, local_off + 26)? as usize;
        let lextra = z_u16le(bytes, local_off + 28)? as usize;
        let data_start = local_off + 30 + lname + lextra;
        let comp = bytes
            .get(data_start..data_start + comp_size)
            .ok_or_else(|| err("zip truncated"))?;
        let mut data: Vec<u8> = Vec::new();
        match method {
            0 => data.extend_from_slice(comp),
            8 => {
                flate2::read::DeflateDecoder::new(comp).read_to_end(&mut data)?;
            }
            m => return Err(err(&format!("zip method {m} không hỗ trợ"))),
        }
        out.push((name, data));
    }
    Ok(out)
}

/// Giải nén ZIP vào `dest`. Khi `overwrite == false`, bỏ qua file đã tồn tại.
/// Trả về số file được ghi mới.
pub fn extract_zip_into(bytes: &[u8], dest: &Path, overwrite: bool) -> std::io::Result<usize> {
    let mut written = 0usize;
    fn u16le(b: &[u8], o: usize) -> std::io::Result<u16> {
        b.get(o..o + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .ok_or_else(|| err("zip truncated"))
    }
    fn u32le(b: &[u8], o: usize) -> std::io::Result<u32> {
        b.get(o..o + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
            .ok_or_else(|| err("zip truncated"))
    }
    fn err(msg: &str) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
    }
    // End of central directory: quét ngược tìm signature PK\x05\x06.
    let mut eocd = None;
    if bytes.len() >= 22 {
        for i in (0..=bytes.len() - 22).rev() {
            if &bytes[i..i + 4] == b"PK\x05\x06" {
                eocd = Some(i);
                break;
            }
        }
    }
    let eocd = eocd.ok_or_else(|| err("không phải file zip"))?;
    let count = u16le(bytes, eocd + 10)? as usize;
    let mut pos = u32le(bytes, eocd + 16)? as usize;
    for _ in 0..count {
        if bytes.get(pos..pos + 4) != Some(b"PK\x01\x02") {
            return Err(err("central directory hỏng"));
        }
        let method = u16le(bytes, pos + 10)?;
        let comp_size = u32le(bytes, pos + 20)? as usize;
        let name_len = u16le(bytes, pos + 28)? as usize;
        let extra_len = u16le(bytes, pos + 30)? as usize;
        let comment_len = u16le(bytes, pos + 32)? as usize;
        let local_off = u32le(bytes, pos + 42)? as usize;
        let ext_attr = u32le(bytes, pos + 38)?;
        let name = String::from_utf8_lossy(
            bytes
                .get(pos + 46..pos + 46 + name_len)
                .ok_or_else(|| err("zip truncated"))?,
        )
        .replace('\\', "/");
        pos += 46 + name_len + extra_len + comment_len;
        if name.ends_with('/') {
            continue;
        }
        // Chống path traversal.
        if name.split('/').any(|p| p == ".." || p.is_empty()) || name.starts_with('/') {
            return Err(err("đường dẫn zip không an toàn"));
        }
        if bytes.get(local_off..local_off + 4) != Some(b"PK\x03\x04") {
            return Err(err("local header hỏng"));
        }
        let lname = u16le(bytes, local_off + 26)? as usize;
        let lextra = u16le(bytes, local_off + 28)? as usize;
        let data_start = local_off + 30 + lname + lextra;
        let comp = bytes
            .get(data_start..data_start + comp_size)
            .ok_or_else(|| err("zip truncated"))?;
        let out_path = dest.join(&name);
        if !overwrite && out_path.exists() {
            continue;
        }
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut data: Vec<u8> = Vec::new();
        match method {
            0 => data.extend_from_slice(comp),
            8 => {
                flate2::read::DeflateDecoder::new(comp).read_to_end(&mut data)?;
            }
            m => return Err(err(&format!("zip method {m} không hỗ trợ"))),
        }
        std::fs::write(&out_path, &data)?;
        written += 1;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = ext_attr >> 16;
            if mode != 0 {
                let _ = std::fs::set_permissions(
                    &out_path,
                    std::fs::Permissions::from_mode(mode & 0o777),
                );
            }
        }
    }
    Ok(written)
}

/// Giải nén (lần đầu) và trả runtime portable. None nếu bản build
/// không nhúng runtime (dev) — caller fallback hệ thống.
pub fn ensure() -> std::io::Result<Option<Runtime>> {
    if !embedded() {
        return Ok(None);
    }
    let hash = zip_sha256();
    let hash12 = &hash[..12];
    let mut last_err = None;
    for dir in candidates(hash12) {
        if !is_ascii_path(&dir) {
            continue;
        }
        let marker = dir.join(".runtime-complete");
        if std::fs::read_to_string(&marker)
            .map(|s| s.trim() == hash)
            .unwrap_or(false)
        {
            if let Some(rt) = runtime_in(&dir) {
                if let (Some(parent), Some(keep)) = (dir.parent(), dir.file_name().and_then(|s| s.to_str())) {
                    cleanup_old_runtimes(parent, keep);
                }
                return Ok(Some(rt));
            }
        }
        match (|| -> std::io::Result<Runtime> {
            std::fs::create_dir_all(&dir)?;
            let probe = dir.join(".write-probe");
            std::fs::write(&probe, b"ok")?;
            let _ = std::fs::remove_file(&probe);
            extract_zip(RUNTIME_ZIP, &dir)?;
            std::fs::write(&marker, &hash)?;
            if let (Some(parent), Some(keep)) = (dir.parent(), dir.file_name().and_then(|s| s.to_str())) {
                cleanup_old_runtimes(parent, keep);
            }
            runtime_in(&dir).ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "runtime giải nén thiếu python/java",
                )
            })
        })() {
            Ok(rt) => return Ok(Some(rt)),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "không tìm được thư mục ASCII để giải nén runtime",
        )
    }))
}

pub fn status_line() -> String {
    if embedded() {
        format!(
            "runtime portable nhúng sẵn ({} MB, sha256 {})",
            RUNTIME_ZIP.len() / 1_000_000,
            &zip_sha256()[..12]
        )
    } else {
        "không nhúng runtime (bản dev), dùng Python/JDK hệ thống".into()
    }
}
