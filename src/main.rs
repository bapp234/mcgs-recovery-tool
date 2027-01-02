#![cfg_attr(
    all(target_os = "windows", not(feature = "console")),
    windows_subsystem = "windows"
)]
//! MCGS Recovery Tool — GUI Rust (egui) + CLI headless.
//!
//! Hai luồng khôi phục:
//!  1. Đầy đủ: backup có #BKCompreProj.bin -> giải nén ra .MCP gốc.
//!  2. Không đầy đủ: dịch ngược runtime -> recovered .MCP + báo cáo.
//! Lõi converter Python/Java được mã hóa (ChaCha20+HMAC, xem
//! pack_crypto.rs) và nhúng trong binary; lúc chạy giải mã vào thư
//! mục tạm riêng, khóa quyền, xóa ngay sau khi chạy xong. Bản khách
//! nhúng Python embeddable + Temurin JRE, không cần cài Python/JDK.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver, Sender};
mod activex;
mod keybindings;
mod license;
mod locale;
mod obf;
mod pack_crypto;
mod runtime;
mod update;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

/// CREATE_NO_WINDOW: subprocess console (Python/javac/java) chạy ngầm,
/// không bật terminal đen che giao diện. Log vẫn qua stdout/stderr pipe.
#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn no_window(cmd: &mut Command) -> &mut Command {
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Gói lõi đã mã hóa lúc build (build.rs): Python core, typeinfo,
/// McgsJetAssembler.java/.class, jars.
static CORE_PACK: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/core.pack"));

fn is_ascii_path(path: &Path) -> bool {
    path.to_string_lossy().is_ascii()
}

/// Thư mục giải mã lõi phải là ASCII trên Windows: javac/java đọc
/// filename đối số theo codepage hệ thống (vd GBK khi locale China),
/// đường dẫn chứa dấu tiếng Việt trong %TEMP% (username có dấu) sẽ bị
/// mangle thành "Invalid filename". Ưu tiên %SystemDrive%\...
fn core_extract_candidates() -> Vec<PathBuf> {
    let unique = format!(
        "mcgs-recovery-core-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            % 1_000_000_000
    );
    let mut out = Vec::new();
    #[cfg(target_os = "windows")]
    {
        if let Ok(pd) = std::env::var("ProgramData") {
            let p = PathBuf::from(pd).join("MCGSRecovery").join(&unique);
            if is_ascii_path(&p) {
                out.push(p);
            }
        }
        out.push(PathBuf::from("C:\\ProgramData\\MCGSRecovery").join(&unique));
        if let Ok(drive) = std::env::var("SystemDrive") {
            out.push(PathBuf::from(format!("{drive}\\")).join(&unique));
        }
        out.push(PathBuf::from("C:\\").join(&unique));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                out.push(dir.join(&unique));
            }
        }
    }
    out.push(std::env::temp_dir().join(&unique));
    out
}

/// Khóa thư mục lõi tạm: chỉ user hiện tại (Windows icacls, best-effort).
fn lock_down_dir(dir: &Path) {
    #[cfg(target_os = "windows")]
    {
        if let Ok(user) = std::env::var("USERNAME") {
            let mut cmd = Command::new("icacls");
            let _ = no_window(&mut cmd)
                .arg(dir)
                .args(["/inheritance:r", "/grant:r", &format!("{user}:(OI)(CI)F")])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
}

/// Giải mã lõi vào thư mục tạm riêng cho lần chạy này.
/// Caller PHẢI xóa thư mục sau khi chạy xong (run_core tự làm).
fn extract_core() -> std::io::Result<PathBuf> {
    // Dev: core/ cạnh exe chỉ khi bật rõ MCGS_DEV_CORE=1, tránh để
    // source lõi đọc được cạnh bản khách.
    if std::env::var("MCGS_DEV_CORE").as_deref() == Ok("1") {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let beside = dir.join("core");
                if beside.join("mcgs_core.py").exists() && is_ascii_path(&beside) {
                    return Ok(beside);
                }
            }
        }
    }
    let files = pack_crypto::unpack_files(CORE_PACK).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
    })?;
    let mut last_err = None;
    for dir in core_extract_candidates() {
        if !is_ascii_path(&dir) {
            continue;
        }
        let attempt = (|| -> std::io::Result<PathBuf> {
            std::fs::create_dir_all(&dir)?;
            lock_down_dir(&dir);
            for (rel, bytes) in &files {
                // Tên trong gói là đường dẫn tương đối an toàn.
                if rel.split('/').any(|p| p == ".." || p.is_empty()) {
                    continue;
                }
                let path = dir.join(rel);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&path, bytes)?;
            }
            Ok(dir.clone())
        })();
        match attempt {
            Ok(d) => return Ok(d),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "không tìm được thư mục ASCII để giải mã lõi",
        )
    }))
}

fn python_cmd() -> Option<&'static str> {
    for cand in ["python3", "python", "py"] {
        let mut cmd = Command::new(cand);
        if no_window(&mut cmd)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return Some(cand);
        }
    }
    None
}

/// Chạy mcgs_core.py, stream từng dòng log qua channel. Trả exit code.
/// Lõi plaintext chỉ tồn tại trong lúc chạy, xóa ngay sau đó.
fn run_core(args: &[String], tx: &Sender<String>) -> i32 {
    let core = match extract_core() {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(format!("[XX] Không giải mã được lõi: {e}"));
            return 1;
        }
    };
    let dev_core = std::env::var("MCGS_DEV_CORE").as_deref() == Ok("1")
        && core.ends_with("core");
    let code = run_core_inner(&core, args, tx);
    if !dev_core {
        let _ = std::fs::remove_dir_all(&core);
    }
    code
}

fn run_core_inner(core: &Path, args: &[String], tx: &Sender<String>) -> i32 {
    // Runtime portable nhúng trong exe (khách không cần cài Python/JDK).
    let rt = match runtime::ensure() {
        Ok(r) => r,
        Err(e) => {
            let _ = tx.send(format!("[XX] Không giải nén được runtime portable: {e}"));
            return 1;
        }
    };
    let py_path: PathBuf = match &rt {
        Some(r) => r.python.clone(),
        None => match python_cmd() {
            Some(c) => PathBuf::from(c),
            None => {
                let _ = tx.send(
                    "[XX] Bản này không nhúng runtime và máy không có Python trong PATH.".into(),
                );
                return 1;
            }
        },
    };
    // Assembler .class: ưu tiên bản giải mã cùng lõi, sau đó runtime cũ.
    let classes: Option<PathBuf> = {
        let in_core = core.join("classes");
        // Cần cả class nội bộ McgsJetAssembler$*.class, thiếu là
        // verify sập NoClassDefFoundError (lỗi v1.1.2).
        let has_inner = std::fs::read_dir(&in_core).is_ok_and(|rd| {
            rd.filter_map(|e| e.ok()).any(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("McgsJetAssembler$") && n.ends_with(".class")
            })
        });
        if in_core.join("McgsJetAssembler.class").exists() && has_inner {
            Some(in_core)
        } else {
            rt.as_ref().and_then(|r| r.classes.clone())
        }
    };
    let mut cmd = Command::new(&py_path);
    let mut child = match no_window(&mut cmd)
        .arg(core.join("mcgs_core.py"))
        .args(args)
        .env("PYTHONIOENCODING", "utf-8")
        .env("PYTHONUTF8", "1")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("MCGS_DEMO", if license::load_state().full { "0" } else { "1" })
        .envs(rt.as_ref().map(|r| {
            [("MCGS_JAVA", r.java.to_string_lossy().into_owned())]
        }).into_iter().flatten())
        .envs(classes.as_ref().map(|c| {
            [("MCGS_ASSEMBLER_CLASSES", c.to_string_lossy().into_owned())]
        }).into_iter().flatten())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(format!("[XX] Không chạy được lõi Python: {e}"));
            return 1;
        }
    };
    let mut handles = Vec::new();
    for stream in [child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
                   child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>)]
    {
        if let Some(s) = stream {
            let tx = tx.clone();
            handles.push(std::thread::spawn(move || {
                for line in BufReader::new(s).lines().map_while(Result::ok) {
                    let _ = tx.send(line);
                }
            }));
        }
    }
    let code = child.wait().map(|s| s.code().unwrap_or(1)).unwrap_or(1);
    for h in handles {
        let _ = h.join();
    }
    code
}

fn output_mcp_filename(input: &str, compat_file_tag: &str) -> String {
    let p = Path::new(input);
    let raw_stem = if p.is_file() {
        p.file_stem().and_then(|s| s.to_str()).unwrap_or("recovered")
    } else {
        p.file_name().and_then(|s| s.to_str()).unwrap_or("recovered")
    };
    let sanitized: String = raw_stem
        .trim()
        .chars()
        .map(|c| match c {
            '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | ' ' => '_',
            _ => c,
        })
        .collect();
    let trimmed = sanitized.trim_matches('_');
    let stem: String = if trimmed.is_empty() {
        "recovered".to_string()
    } else {
        trimmed.chars().take(48).collect()
    };
    let tag = compat_file_tag.trim();
    if tag.is_empty() {
        "recovered.mcp".to_string()
    } else {
        format!("{stem}_{tag}.mcp")
    }
}

fn scan_compat_tag(input: &str) -> String {
    let (stx, srx) = channel::<String>();
    let code = run_core(&["scan".into(), input.into()], &stx);
    drop(stx);
    if code != 0 {
        return String::new();
    }
    for line in srx {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
            if let Some(tag) = v["compat_file_tag"].as_str() {
                return tag.trim().to_string();
            }
        }
    }
    String::new()
}

fn recover_one(input:&str,out_root:&Path,reserved:&mut Vec<PathBuf>,tx:&Sender<String>,replace_plugins:bool,reset_password:bool,compat_file_tag:&str) -> (i32, PathBuf, PathBuf) {
    // Tự bổ sung component ActiveX còn thiếu + cảnh báo locale
    // (chạy 1 lần/tiến trình, các lần sau lấy cảnh báo đã lưu).
    let env_warnings=activex::ensure(&mut |l|{let _=tx.send(l);});
    let st=license::load_state();
    if !st.full && st.demo_remaining()==0 {
        let _=tx.send("[XX] Bản dùng thử đã hết lượt. Vào menu Kích hoạt(K) để nhập key.".into());
        return (3, out_root.to_path_buf(), out_root.join("recovered.mcp"));
    }
    let mut out=unique_output_dir(out_root,Path::new(input),reserved);
    if !st.full {
        let name=format!("{}-DEMO",out.file_name().unwrap_or_default().to_string_lossy());
        out=out_root.join(name);
        let mut n=2; let base=out.clone();
        while out.exists() || reserved.contains(&out) { out=PathBuf::from(format!("{}-{n}",base.display())); n+=1; }
        reserved.push(out.clone());
    }
    let _=std::fs::create_dir_all(&out);
    let _=tx.send(format!("[OK] {} -> {}",Path::new(input).display(),out.display()));
    let mut core_args=vec!["recover".into(),
        if replace_plugins{"--replace-missing-plugins".into()}else{"--no-replace-missing-plugins".into()}];
    if reset_password{core_args.push("--reset-project-password".into());}
    let resolved_tag = if compat_file_tag.trim().is_empty() {
        scan_compat_tag(input)
    } else {
        compat_file_tag.to_string()
    };
    let out_file = out.join(output_mcp_filename(input, &resolved_tag));
    core_args.extend([
        input.into(),
        out_file.to_string_lossy().into_owned(),
        out.join("bao-cao-khoi-phuc.md").to_string_lossy().into_owned()]);
    let (ctx, crx) = channel::<String>();
    let fwd_tx = tx.clone();
    let collector = std::thread::spawn(move || {
        let mut needed: Vec<String> = Vec::new();
        for line in crx {
            if let Some(rest) = line.strip_prefix("DRIVER_NEEDED:") {
                for part in rest.trim().split('|').take(2) {
                    let s = part.trim().to_string();
                    if !s.is_empty() && !needed.contains(&s) {
                        needed.push(s);
                    }
                }
            } else {
                let _ = fwd_tx.send(line);
            }
        }
        needed
    });
    let code=run_core(&core_args,&ctx);
    drop(ctx);
    let needed = collector.join().unwrap_or_default();
    if code == 0 && !needed.is_empty() {
        activex::sync_online_packs(Some(&needed), &mut |l| { let _ = tx.send(l); });
    }
    if code==0 && !env_warnings.is_empty() {
        // Ghi cảnh báo môi trường (component/locale) vào cuối báo cáo.
        let report=out.join("bao-cao-khoi-phuc.md");
        if let Ok(mut text)=std::fs::read_to_string(&report) {
            text.push_str("\n## Lưu ý môi trường mở project\n\n");
            for w in &env_warnings { text.push_str(&format!("- {w}\n")); }
            let _=std::fs::write(&report,text);
        }
    }
    if code==0 && !st.full {
        license::record_demo_success();
    }
    (code, out, out_file)
}

/// Cờ thay plugin thiếu component: mặc định TẮT (bảng Recipe/báo lỗi
/// thật hiện được khi máy có component ActiveX); --replace-plugins bật.
fn parse_replace_flag(args:&[String]) -> (bool,bool,Vec<String>) {
    let mut replace=false; let mut reset=false; let mut rest=Vec::new();
    for a in args { match a.as_str() {
        "--replace-plugins" => replace=true,
        "--no-replace-plugins" => replace=false,
        "--reset-project-password" => reset=true,
        _ => rest.push(a.clone()),
    } }
    (replace,reset,rest)
}

fn cli(args: &[String]) -> i32 {
    let (tx, rx) = channel::<String>();
    let printer = std::thread::spawn(move || { for line in rx { println!("{line}"); } });
    let code = match args[0].as_str() {
        "scan" if args.len() == 2 => run_core(&["scan".into(), args[1].clone()], &tx),
        "check-components" => { activex::ensure(&mut |l|{let _=tx.send(l);}); 0 }
        "sync-drivers" => {
            activex::ensure(&mut |l| { let _ = tx.send(l); });
            activex::sync_online_packs(None, &mut |l| { let _ = tx.send(l); });
            0
        }
        "machine-id" => { println!("{}",license::machine_id()); 0 }
        "license-status" => { let st=license::load_state(); println!("machine={} full={} demo_used={} demo_remaining={}",st.machine_id,st.full,st.demo_used,st.demo_remaining()); 0 }
        "activate" if args.len()==2 => match license::activate(&args[1]) {
            Ok(st)=>{println!("Kích hoạt FULL thành công cho máy {}",st.machine_id);0}
            Err(e)=>{eprintln!("Kích hoạt thất bại: {e}");1}
        },
        "recover" if args.len() >= 3 => {
            let (replace,reset,rest)=parse_replace_flag(&args[1..]);
            if rest.len()!=2 { eprintln!("Cách dùng: mcgs-recovery-tool recover [--replace-plugins] [--reset-project-password] <backup> <thư_mục_xuất_chung>"); 2 }
            else { let mut reserved=Vec::new();
                recover_one(&rest[0],&PathBuf::from(&rest[1]),&mut reserved,&tx,replace,reset,"").0 }
        }
        "batch" if args.len() >= 3 => {
            let (replace,reset,rest)=parse_replace_flag(&args[1..]);
            let st=license::load_state();
            if rest.len()<2 { eprintln!("Cách dùng: mcgs-recovery-tool batch [--replace-plugins] [--reset-project-password] <thư_mục_xuất_chung> <backup1> [backup2 ...]"); 2 }
            else {
                let _=st;
                let out_root=PathBuf::from(&rest[0]); let mut reserved=Vec::new(); let mut code=0;
                let total=rest.len()-1; let mut ok=0usize; let mut fail=0usize;
                for (i,input) in rest[1..].iter().enumerate() {
                    let _=tx.send(format!("[OK] [{}/{}] {}",i+1,total,input));
                    let (c,_out,_file)=recover_one(input,&out_root,&mut reserved,&tx,replace,reset,"");
                    if c!=0{code=c;fail+=1;}else{ok+=1;}
                }
                let _=tx.send(format!("[{}] Tổng kết hàng đợi: {ok}/{total} thành công, {fail} thất bại.",if fail==0{"OK"}else{"!!"}));
                code
            }
        }
        _ => {
            eprintln!("Cách dùng:\n  mcgs-recovery-tool                (mở giao diện)\n  mcgs-recovery-tool scan <thư_mục_backup>\n  mcgs-recovery-tool recover [--replace-plugins] [--reset-project-password] <backup> <thư_mục_xuất_chung>\n  mcgs-recovery-tool batch [--replace-plugins] [--reset-project-password] <thư_mục_xuất_chung> <backup1> [backup2 ...]\n  mcgs-recovery-tool machine-id\n  mcgs-recovery-tool activate <KEY>");
            2
        }
    };
    drop(tx); let _=printer.join(); code
}

fn unique_output_dir(root: &Path, input: &Path, reserved: &mut Vec<PathBuf>) -> PathBuf {
    let base = if input.is_file() {
        input.file_stem()
    } else {
        input.file_name()
    }
    .map(|n| n.to_string_lossy().into_owned())
    .filter(|n| !n.trim().is_empty())
    .unwrap_or_else(|| "backup".into());
    let safe: String = base.chars().map(|c| if "\\/:*?\"<>|".contains(c) { '_' } else { c }).collect();
    let safe = safe.trim().trim_end_matches('.');
    let safe = if safe.is_empty() { "backup" } else { safe };
    let mut candidate = root.join(safe);
    let mut n = 2;
    while candidate.exists() || reserved.contains(&candidate) {
        candidate = root.join(format!("{safe}-{n}"));
        n += 1;
    }
    reserved.push(candidate.clone());
    candidate
}

fn open_folder(path: &Path) {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("explorer");
        let _ = no_window(&mut cmd).arg(path).spawn();
    }
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(path).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(path).spawn();
}

/// Mở file bằng ứng dụng mặc định (file .MCP -> McgsPro).
fn open_file(path: &Path) {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("cmd");
        let _ = no_window(&mut cmd).args(["/C", "start", "", &path.to_string_lossy()]).spawn();
    }
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(path).spawn();
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(path).spawn();
}

/// Chống debug cơ bản (chỉ bản release/Windows): đang bị debugger
/// gắn vào thì ghi log và thoát lịch sự. Không dùng kỹ thuật hung
/// hăng để tránh antivirus báo nhầm.
fn anti_debug_check() {
    #[cfg(all(target_os = "windows", not(debug_assertions)))]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn IsDebuggerPresent() -> i32;
        }
        if unsafe { IsDebuggerPresent() } != 0 {
            write_log("Phát hiện debugger, tool tự đóng.");
            show_error_box("Tool không chạy khi đang bị gắn debugger.");
            std::process::exit(0);
        }
    }
}
// ---------------------------------------------------------------- GUI
// Phong cách phần mềm công nghiệp: tối #1e2126, hổ phách #f5a623,
// góc vuông, ít chữ, menu bar kiểu McgsPro, log terminal.
// Mọi thông tin (component/locale/mật khẩu/plugin) tự quét khi CHẠY
// và chỉ báo trong log. Không hiện số lượt demo, không checkbox.

use egui::{Color32, FontFamily, FontId, Margin, Pos2, Rect, RichText, Rounding, Stroke, Vec2};

const TEXT: Color32 = Color32::from_rgb(0xe8, 0xea, 0xed);
const MUTED: Color32 = Color32::from_rgb(0x9a, 0xa3, 0xad);
const GREEN: Color32 = Color32::from_rgb(0x8f, 0xd1, 0x8f);
const RED: Color32 = Color32::from_rgb(0xff, 0x8a, 0x80);
const YELLOW: Color32 = Color32::from_rgb(0xf5, 0xc5, 0x42);
const PATH_BLUE: Color32 = Color32::from_rgb(0x79, 0xc0, 0xff);

fn txt(s: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(s).font(FontId::new(size, FontFamily::Proportional)).color(color)
}
fn txt_b(s: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(s).font(FontId::new(size, FontFamily::Name("bold".into()))).color(color)
}

/// Bảng màu giao diện WinForms (hỗ trợ chế độ Sáng / Tối).
#[derive(Clone, Copy)]
struct Theme {
    dark: bool,
    bg: Color32,
    bar: Color32,
    panel: Color32,
    panel_alt: Color32,
    border: Color32,
    border_strong: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
    accent_hover: Color32,
    accent_text: Color32,
    accent_disabled: Color32,
    success: Color32,
    success_bg: Color32,
    warning: Color32,
    warning_bg: Color32,
    danger: Color32,
    danger_bg: Color32,
    info: Color32,
    log_bg: Color32,
    progress_track: Color32,
    hover_bg: Color32,
    active_bg: Color32,
}

impl Theme {
    fn from_dark(dark: bool) -> Self {
        if dark { Self::dark() } else { Self::light() }
    }

    fn light() -> Self {
        Self {
            dark: false,
            bg: Color32::from_rgb(0xea, 0xea, 0xea),
            bar: Color32::from_rgb(0xff, 0xff, 0xff),
            panel: Color32::from_rgb(0xff, 0xff, 0xff),
            panel_alt: Color32::from_rgb(0xf2, 0xf3, 0xf5),
            border: Color32::from_rgb(0xb8, 0xb8, 0xb8),
            border_strong: Color32::from_rgb(0x88, 0x88, 0x88),
            text: Color32::from_rgb(0x1b, 0x1b, 0x1b),
            muted: Color32::from_rgb(0x55, 0x55, 0x55),
            accent: Color32::from_rgb(0x00, 0x78, 0xd4),
            accent_hover: Color32::from_rgb(0x10, 0x6e, 0xbe),
            accent_text: Color32::WHITE,
            accent_disabled: Color32::from_rgb(0x9c, 0xc7, 0xe8),
            success: Color32::from_rgb(0x10, 0x7c, 0x10),
            success_bg: Color32::from_rgb(0xdf, 0xf6, 0xdd),
            warning: Color32::from_rgb(0x9d, 0x5d, 0x00),
            warning_bg: Color32::from_rgb(0xff, 0xf4, 0xce),
            danger: Color32::from_rgb(0xc4, 0x2b, 0x1c),
            danger_bg: Color32::from_rgb(0xfd, 0xe7, 0xe9),
            info: Color32::from_rgb(0x00, 0x5a, 0x9e),
            log_bg: Color32::from_rgb(0xf7, 0xf7, 0xf7),
            progress_track: Color32::from_rgb(0xd8, 0xd8, 0xd8),
            hover_bg: Color32::from_rgb(0xdc, 0xeb, 0xf9),
            active_bg: Color32::from_rgb(0xc2, 0xdf, 0xf7),
        }
    }

    fn dark() -> Self {
        Self {
            dark: true,
            bg: Color32::from_rgb(0x18, 0x18, 0x18),
            bar: Color32::from_rgb(0x23, 0x23, 0x25),
            panel: Color32::from_rgb(0x24, 0x24, 0x26),
            panel_alt: Color32::from_rgb(0x30, 0x30, 0x34),
            border: Color32::from_rgb(0x4d, 0x4d, 0x52),
            border_strong: Color32::from_rgb(0x6e, 0x6e, 0x75),
            text: Color32::from_rgb(0xee, 0xee, 0xee),
            muted: Color32::from_rgb(0xa4, 0xa4, 0xaa),
            accent: Color32::from_rgb(0x00, 0x78, 0xd4),
            accent_hover: Color32::from_rgb(0x1c, 0x8c, 0xe0),
            accent_text: Color32::WHITE,
            accent_disabled: Color32::from_rgb(0x2c, 0x52, 0x70),
            success: Color32::from_rgb(0x4e, 0xc9, 0x69),
            success_bg: Color32::from_rgb(0x1b, 0x33, 0x20),
            warning: Color32::from_rgb(0xdc, 0xa8, 0x32),
            warning_bg: Color32::from_rgb(0x38, 0x2c, 0x12),
            danger: Color32::from_rgb(0xf1, 0x6c, 0x68),
            danger_bg: Color32::from_rgb(0x3b, 0x1c, 0x1d),
            info: Color32::from_rgb(0x4f, 0xa8, 0xf2),
            log_bg: Color32::from_rgb(0x1b, 0x1b, 0x1d),
            progress_track: Color32::from_rgb(0x42, 0x42, 0x47),
            hover_bg: Color32::from_rgb(0x3a, 0x3f, 0x47),
            active_bg: Color32::from_rgb(0x09, 0x47, 0x71),
        }
    }

    fn apply_visuals(&self, ctx: &egui::Context) {
        let mut visuals = if self.dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.panel_fill = self.bg;
        visuals.window_fill = self.panel;
        visuals.extreme_bg_color = self.panel_alt;
        visuals.override_text_color = Some(self.text);
        visuals.widgets.noninteractive.bg_fill = self.panel;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, self.border);
        visuals.widgets.inactive.bg_fill = self.panel_alt;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, self.border_strong);
        visuals.widgets.hovered.bg_fill = self.hover_bg;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, self.accent);
        visuals.widgets.active.bg_fill = self.active_bg;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, self.accent);
        visuals.selection.bg_fill = self.accent;
        visuals.selection.stroke = Stroke::new(1.0_f32, self.accent_text);
        visuals.window_rounding = Rounding::same(3.0);
        visuals.menu_rounding = Rounding::same(2.0);
        visuals.window_shadow = egui::epaint::Shadow::NONE;
        visuals.popup_shadow = egui::epaint::Shadow::NONE;
        for w in [
            &mut visuals.widgets.noninteractive,
            &mut visuals.widgets.inactive,
            &mut visuals.widgets.hovered,
            &mut visuals.widgets.active,
            &mut visuals.widgets.open,
        ] {
            w.rounding = Rounding::same(2.0);
        }
        ctx.set_visuals(visuals);
    }
}

/// Thêm tiền tố [OK]/[!!]/[XX] cho dòng log chưa có, theo nội dung.
fn classify(line: &str) -> String {
    let line_owned = line.replace(r"\\?\", "");
    let line = line_owned.as_str();
    if line.starts_with("[OK]") || line.starts_with("[!!]") || line.starts_with("[XX]") {
        return line.to_string();
    }
    let lower = line.to_lowercase();
    // "báo lỗi" là tên bảng alarm, không phải lỗi; "đã đủ/đã bổ sung"
    // là thành công dù dòng có chứa chữ "lỗi" trong "báo lỗi".
    let probe = lower.replace("báo lỗi", "alarm");
    // Dòng traceback Python không bao giờ là [OK].
    if lower.starts_with("traceback")
        || lower.contains("calledprocesserror")
        || (lower.trim_start().starts_with("file \"") && lower.contains(", line "))
        || lower.trim_start().starts_with("^^^")
        || lower.contains("exception in thread")
    {
        return format!("[XX] {line}");
    }
    if lower.contains("đã đủ") || lower.contains("đã bổ sung") {
        format!("[OK] {line}")
    } else if lower.starts_with("cảnh báo")
        || lower.contains("cảnh báo:")
        || lower.contains("không phải chinese")
        || lower.contains("chưa chọn")
        || lower.contains("chưa có")
    {
        format!("[!!] {line}")
    } else if probe.contains("lỗi")
        || probe.contains("error")
        || probe.contains("thất bại")
        || probe.contains("traceback")
        || probe.contains("không chạy được")
        || probe.contains("không giải")
    {
        format!("[XX] {line}")
    } else {
        format!("[OK] {line}")
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Menu {
    None,
    File,
}

#[derive(Clone, Copy, PartialEq)]
enum Modal {
    None,
    Locale,
    Activate,
    Update,
    Drivers,
    Alert,
}


#[derive(Clone, Copy, PartialEq)]
enum ItemStatus { Waiting, Running, Done, Failed }

#[derive(Clone)]
struct QueueItem {
    path: String,
    selected: bool,
    status: ItemStatus,
    out_dir: Option<PathBuf>,
    out_file: Option<PathBuf>,
}

impl QueueItem {
    fn new(path: String) -> Self {
        Self { path, selected: true, status: ItemStatus::Waiting, out_dir: None, out_file: None }
    }
    fn is_mcp_file(&self) -> bool {
        self.path.to_ascii_lowercase().ends_with(".mcp")
    }
    fn name(&self) -> String {
        Path::new(&self.path).file_name().map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.trim().is_empty()).unwrap_or_else(|| self.path.clone())
    }
}

#[derive(Clone)]
struct ResultBlock {
    success: bool,
    out_dir: PathBuf,
    out_file: Option<PathBuf>,
    size_bytes: Option<u64>,
    windows: Option<u64>,
    controls: Option<u64>,
}

#[derive(Clone)]
enum LogEntry {
    Line(String),
    Result(ResultBlock),
}

impl LogEntry {
    fn plain(&self) -> String {
        match self {
            LogEntry::Line(l) => l.clone(),
            LogEntry::Result(r) => {
                let sep = "=".repeat(64);
                let mut out = format!("{sep}\nKẾT QUẢ: {}\nThư mục xuất: {}\n",
                    if r.success { "THÀNH CÔNG" } else { "THẤT BẠI" }, r.out_dir.display());
                match &r.out_file {
                    Some(f) => {
                        let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        let mut meta = Vec::new();
                        if let Some(b) = r.size_bytes { meta.push(format!("{:.2} MB", b as f64 / 1_048_576.0).replace('.', ",")); }
                        if let Some(w) = r.windows { meta.push(format!("{w} cửa sổ")); }
                        if let Some(c) = r.controls { meta.push(format!("{c} control")); }
                        if meta.is_empty() { out.push_str(&format!("File xuất: {name}\n")); }
                        else { out.push_str(&format!("File xuất: {name} ({})\n", meta.join(" · "))); }
                    }
                    None => out.push_str("File xuất: không có\n"),
                }
                out.push_str(&sep);
                out
            }
        }
    }
}

enum GuiMsg {
    Line(String),
    ItemStart(usize),
    ItemDone(usize, ResultBlock),
    UpdateLine(String),
    UpdateDone,
    DriverLine(String),
    DriverDone,
}

enum AuthMsg {
    Activated(Result<license::LicenseState, String>, bool),
    UsbBound(Result<PathBuf, String>),
}

/// Rút gọn đường dẫn dài để hiện cột trái: giữ đầu + đuôi.
fn shorten_path(path: &str, max: usize) -> String {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= max { return path.to_string(); }
    let head: String = chars.iter().take(14).collect();
    let tail: String = chars.iter().skip(chars.len() - (max - 15)).collect();
    format!("{head}…{tail}")
}

/// Tô màu một dòng log: tiền tố [OK] xanh/[!!] vàng/[XX] đỏ,
/// đường dẫn (X:\\... hoặc *.mcp) xanh dương, còn lại chữ thường.
fn log_layout(line: &str) -> egui::text::LayoutJob {
    use egui::text::{LayoutJob, TextFormat};
    let font = FontId::new(12.0, FontFamily::Monospace);
    let fmt = |color: Color32| TextFormat { font_id: font.clone(), color, ..Default::default() };
    let mut job = LayoutJob::default();
    let (tag, rest) = if let Some(r) = line.strip_prefix("[OK]") { (Some(("[OK]", GREEN)), r) }
        else if let Some(r) = line.strip_prefix("[!!]") { (Some(("[!!]", YELLOW)), r) }
        else if let Some(r) = line.strip_prefix("[XX]") { (Some(("[XX]", RED)), r) }
        else { (None, line) };
    if let Some((t, c)) = tag { job.append(t, 0.0, fmt(c)); }
    // Tìm đoạn đường dẫn: mẫu ổ đĩa X:\\ tới cuối dòng hoặc " -> ",
    // và tên file .mcp đứng riêng.
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut plain_start = 0usize;
    while i < rest.len() {
        let is_drive = i + 2 < rest.len() && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':' && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
            && (i == 0 || bytes[i - 1] == b' ');
        if is_drive {
            if plain_start < i { job.append(&rest[plain_start..i], 0.0, fmt(TEXT)); }
            let mut end = rest.len();
            if let Some(pos) = rest[i..].find(" -> ") { end = i + pos; }
            job.append(&rest[i..end], 0.0, fmt(PATH_BLUE));
            i = end; plain_start = end;
            continue;
        }
        i += rest[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    if plain_start < rest.len() {
        // Tô xanh tên file .mcp trong phần còn lại nếu có.
        let tail = &rest[plain_start..];
        if let Some(pos) = tail.to_lowercase().find(".mcp") {
            let start = tail[..pos].rfind(|c: char| c.is_whitespace()).map(|p| p + 1).unwrap_or(0);
            if start > 0 { job.append(&tail[..start], 0.0, fmt(TEXT)); }
            job.append(&tail[start..pos + 4], 0.0, fmt(PATH_BLUE));
            if pos + 4 < tail.len() { job.append(&tail[pos + 4..], 0.0, fmt(MUTED)); }
        } else {
            job.append(tail, 0.0, fmt(TEXT));
        }
    }
    job
}

struct App {
    folders: Vec<QueueItem>,
    output_dir: String,
    log: Vec<LogEntry>,
    log_focused: bool,
    log_selected_all: bool,
    running: bool,
    rx: Option<Receiver<GuiMsg>>,
    done_rx: Option<Receiver<i32>>,
    license: license::LicenseState,
    key_input: String,
    keys: keybindings::KeyBindings,
    menu: Menu,
    menu_rect: Option<Rect>,
    modal: Modal,
    locale_name: String,
    locale_dont_ask: bool,
    dark_mode: bool,
    progress_anim: f32,
    centered: bool,
    update_status: String,
    update_checking: bool,
    alert_title: String,
    alert_message: String,
    alert_is_error: bool,
    usb_drives: Vec<license::UsbDriveInfo>,
    usb_scanning: bool,
    usb_rx: Option<Receiver<Vec<license::UsbDriveInfo>>>,
    auth_busy: bool,
    auth_busy_text: String,
    auth_rx: Option<Receiver<AuthMsg>>,
    driver_targets: Vec<(PathBuf, bool)>,
    local_driver_dir: String,
    bg_update_rx: Option<Receiver<Option<(String, update::UpdateKind, String)>>>,
    available_update: Option<(String, update::UpdateKind, String)>,
}

impl Default for App {
    fn default() -> Self {
        let (keys, key_warn) = keybindings::load();
        let mut log: Vec<LogEntry> = Vec::new();
        if let Some(w) = key_warn {
            log.push(LogEntry::Line(classify(&w)));
        }
        // Kiểm tra/bổ sung component ActiveX ngay khi mở tool.
        activex::ensure(&mut |l| log.push(LogEntry::Line(classify(&l))));
        let output_dir = license::get_setting("output_dir")
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        if output_dir.is_empty() {
            log.push(LogEntry::Line("[OK] Chọn thư mục backup rồi bấm CHẠY.".into()));
        } else {
            log.push(LogEntry::Line(format!("[OK] Thư mục xuất: {output_dir}")));
        }
        let dont_ask = license::get_setting("locale_dont_ask")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let modal = if !activex::locale_is_zh_cn() && !dont_ask {
            Modal::Locale
        } else {
            Modal::None
        };
        let dark_mode = license::get_setting("dark_mode")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let local_driver_dir = license::get_setting("local_driver_dir")
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        let (bg_tx, bg_rx) = channel();
        std::thread::spawn(move || {
            let _ = bg_tx.send(update::check_silent());
        });
        license::spawn_background_refresh();
        Self {
            folders: Vec::new(),
            output_dir,
            log,
            log_focused: false,
            log_selected_all: false,
            running: false,
            rx: None,
            done_rx: None,
            license: license::load_state(),
            key_input: String::new(),
            keys,
            menu: Menu::None,
            menu_rect: None,
            modal,
            locale_name: activex::system_locale_name(),
            locale_dont_ask: false,
            dark_mode,
            progress_anim: 0.0,
            centered: false,
            update_status: String::new(),
            update_checking: false,
            alert_title: String::new(),
            alert_message: String::new(),
            alert_is_error: false,
            usb_drives: Vec::new(),
            usb_scanning: false,
            usb_rx: None,
            auth_busy: false,
            auth_busy_text: String::new(),
            auth_rx: None,
            driver_targets: Vec::new(),
            local_driver_dir,
            bg_update_rx: Some(bg_rx),
            available_update: None,
        }
    }
}

impl App {
    fn push_log(&mut self, line: String) {
        self.log.push(LogEntry::Line(classify(&line)));
        self.trim_log();
    }

    fn push_result(&mut self, block: ResultBlock) {
        self.log.push(LogEntry::Result(block));
        self.trim_log();
    }

    fn trim_log(&mut self) {
        if self.log.len() > 800 {
            self.log.drain(..self.log.len() - 800);
        }
    }

    fn log_plain(&self) -> String {
        self.log.iter().map(|e| e.plain()).collect::<Vec<_>>().join("\n")
    }

    fn show_alert(&mut self, title: impl Into<String>, message: impl Into<String>, is_error: bool) {
        self.alert_title = title.into();
        self.alert_message = message.into();
        self.alert_is_error = is_error;
        self.menu = Menu::None;
        self.modal = Modal::Alert;
    }

    fn refresh_queue(&mut self) {
        if self.running { return; }
        if self.folders.is_empty() {
            self.push_log("[!!] Hàng đợi trống, chưa có mục nào để làm mới.".into());
            self.show_alert("Cảnh báo", "Hàng đợi đang trống, chưa có mục nào để làm mới.", false);
            return;
        }
        let mut missing = 0usize;
        for item in &mut self.folders {
            item.status = ItemStatus::Waiting;
            item.out_dir = None;
            item.out_file = None;
            if !Path::new(&item.path).exists() { missing += 1; }
        }
        let total = self.folders.len();
        if missing == 0 {
            self.push_log(format!("[OK] Làm mới: {total} mục trong hàng đợi, tất cả còn tồn tại, trạng thái về chờ chạy."));
        } else {
            self.push_log(format!("[!!] Làm mới: {total} mục trong hàng đợi, {missing} mục không còn tồn tại."));
        }
    }

    fn clear_all(&mut self) {
        if self.running { return; }
        self.folders.clear();
        self.log.clear();
        self.log_selected_all = false;
        self.progress_anim = 0.0;
        self.push_log("[OK] Đã xóa hàng đợi và log.".into());
    }

    fn choose_folders(&mut self) {
        if self.running {
            return;
        }
        // Chọn nhiều thư mục cùng lúc (Ctrl/Shift trong hộp thoại),
        // mặc định tích chọn hết.
        if let Some(dirs) = rfd::FileDialog::new().pick_folders() {
            let mut added = 0usize;
            for d in dirs {
                let path = d.to_string_lossy().into_owned();
                if !self.folders.iter().any(|f| f.path == path) {
                    self.folders.push(QueueItem::new(path.clone()));
                    added += 1;
                    self.push_log(format!("[OK] Đã chọn thư mục: {path}"));
                }
            }
            if added > 0 {
                self.push_log(format!(
                    "[OK] Hàng đợi: {} mục, bấm CHẠY để xử lý các mục đã tích chọn.",
                    self.folders.len()
                ));
            }
        }
    }

    fn choose_files(&mut self) {
        if self.running {
            return;
        }
        // Chọn 1 hoặc nhiều file .MCP lẻ để gỡ mật khẩu trực tiếp (mặc định tích chọn hết).
        if let Some(files) = rfd::FileDialog::new()
            .add_filter("MCGS Project (*.mcp)", &["mcp", "MCP"])
            .pick_files()
        {
            let mut added = 0usize;
            for f in files {
                let path = f.to_string_lossy().into_owned();
                if !self.folders.iter().any(|q| q.path == path) {
                    self.folders.push(QueueItem::new(path.clone()));
                    added += 1;
                    self.push_log(format!("[OK] Đã chọn file .MCP: {path}"));
                }
            }
            if added > 0 {
                self.push_log(format!(
                    "[OK] Hàng đợi: {} mục, bấm CHẠY để xử lý các mục đã tích chọn.",
                    self.folders.len()
                ));
            }
        }
    }

    fn choose_output(&mut self) {
        if let Some(d) = rfd::FileDialog::new().pick_folder() {
            self.output_dir = d.to_string_lossy().into_owned();
            license::set_setting(
                "output_dir",
                serde_json::Value::String(self.output_dir.clone()),
            );
            self.push_log(format!("[OK] Thư mục xuất: {}", self.output_dir));
        }
    }

    fn copy_log(&mut self, ctx: &egui::Context) {
        ctx.copy_text(self.log_plain());
        self.push_log("[OK] Đã sao chép toàn bộ log.".into());
    }

    fn open_output(&mut self) {
        if self.output_dir.trim().is_empty() {
            self.push_log("[!!] Chưa chọn thư mục xuất.".into());
            self.show_alert("Cảnh báo", "Chưa chọn thư mục xuất.", false);
        } else {
            open_folder(Path::new(&self.output_dir));
        }
    }

    fn spawn_run(&mut self) {
        if self.running {
            return;
        }
        if self.folders.is_empty() {
            self.push_log("[!!] Chưa chọn thư mục backup hoặc file .MCP.".into());
            self.show_alert("Cảnh báo", "Chưa chọn thư mục backup hoặc file .MCP.", false);
            return;
        }
        let selected_items: Vec<(usize, String)> = self
            .folders
            .iter()
            .enumerate()
            .filter(|(_, f)| f.selected)
            .map(|(i, f)| (i, f.path.clone()))
            .collect();
        if selected_items.is_empty() {
            self.push_log("[!!] Chưa tích chọn mục nào trong hàng đợi để chạy.".into());
            self.show_alert("Cảnh báo", "Chưa tích chọn mục nào trong hàng đợi để chạy.", false);
            return;
        }
        if self.output_dir.trim().is_empty() {
            // Chọn đường dẫn xuất một lần, tool nhớ luôn.
            self.choose_output();
            if self.output_dir.trim().is_empty() {
                self.push_log("[!!] Chưa chọn thư mục xuất.".into());
                self.show_alert("Cảnh báo", "Chưa chọn thư mục xuất.", false);
                return;
            }
        }
        for (idx, _) in &selected_items {
            if let Some(item) = self.folders.get_mut(*idx) {
                item.status = ItemStatus::Waiting;
                item.out_dir = None;
                item.out_file = None;
            }
        }
        let out_root = PathBuf::from(&self.output_dir);
        let (tx, rx) = channel::<GuiMsg>();
        let (dtx, drx) = channel::<i32>();
        self.rx = Some(rx);
        self.done_rx = Some(drx);
        self.running = true;
        self.progress_anim = 0.0;
        std::thread::spawn(move || {
            // Hàng đợi: chỉ xử lý lần lượt các mục đã tích chọn.
            let total = selected_items.len();
            let line = |tx: &Sender<GuiMsg>, l: String| { let _ = tx.send(GuiMsg::Line(l)); };
            line(&tx, format!("[OK] Hàng đợi {total} mục đã chọn, chạy lần lượt."));
            let mut reserved = Vec::new();
            let mut code = 0;
            let mut ok_count = 0usize;
            let mut fail_count = 0usize;
            for (step, (idx, path)) in selected_items.iter().enumerate() {
                let idx = *idx;
                let _ = tx.send(GuiMsg::ItemStart(idx));
                line(&tx, format!("[OK] [{}/{}] {}", step + 1, total, path));
                // Quét tự động trước khi chạy, báo trong log.
                let scan_info = std::sync::Arc::new(std::sync::Mutex::new((None::<u64>, None::<u64>, String::new())));
                let (scan_tx, scan_rx) = channel::<String>();
                let tx2 = tx.clone();
                let info2 = scan_info.clone();
                let fwd = std::thread::spawn(move || {
                    for l in scan_rx {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&l) {
                            let get = |k: &str| match &v[k] {
                                serde_json::Value::Null => "—".into(),
                                o => o.to_string().trim_matches('"').to_string(),
                            };
                            let compat_tag = v["compat_file_tag"].as_str().unwrap_or("").to_string();
                            let origin_ver = v["origin_version"].as_str().unwrap_or("").trim().to_string();
                            let compat_sum = v["compat_summary_vi"].as_str().unwrap_or("").trim().to_string();
                            if let Ok(mut g) = info2.lock() {
                                *g = (v["windows"].as_u64(), v["controls"].as_u64(), compat_tag);
                            }
                            let _ = tx2.send(GuiMsg::Line(format!(
                                "[OK] Quét: {} · {} object · {} cửa sổ · {} control · {} biến",
                                get("mode_vi"), get("objects"), get("windows"),
                                get("controls"), get("variables")
                            )));
                            if !origin_ver.is_empty() {
                                let _ = tx2.send(GuiMsg::Line(format!(
                                    "[OK] Phiên bản gốc: {origin_ver} · {compat_sum}"
                                )));
                            }
                            if v["mode"] != "full" && v["mode"] != "mcp_file" {
                                if let Some(losses) = v["losses"].as_array() {
                                    for loss in losses.iter().filter_map(|x| x.as_str()) {
                                        let _ = tx2.send(GuiMsg::Line(format!("[!!] {loss}")));
                                    }
                                }
                            }
                        } else {
                            let _ = tx2.send(GuiMsg::Line(l));
                        }
                    }
                });
                let scan_code = run_core(&["scan".into(), path.clone()], &scan_tx);
                drop(scan_tx);
                let _ = fwd.join();
                let (windows, controls, compat_tag) = scan_info
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or((None, None, String::new()));
                if scan_code != 0 {
                    code = scan_code;
                    fail_count += 1;
                    line(&tx, format!("[XX] [{}/{}] Thất bại khi quét, chuyển mục tiếp theo.", step + 1, total));
                    let _ = tx.send(GuiMsg::ItemDone(idx, ResultBlock {
                        success: false, out_dir: out_root.clone(), out_file: None,
                        size_bytes: None, windows, controls,
                    }));
                    continue;
                }
                // Core chạy qua channel String riêng, chuyển tiếp thành GuiMsg.
                let (core_tx, core_rx) = channel::<String>();
                let tx3 = tx.clone();
                let fwd2 = std::thread::spawn(move || {
                    for l in core_rx { let _ = tx3.send(GuiMsg::Line(l)); }
                });
                let (c, out_dir, out_file) = recover_one(path, &out_root, &mut reserved, &core_tx, false, true, &compat_tag);
                drop(core_tx);
                let _ = fwd2.join();
                let (success, file_opt, size) = if c == 0 && out_file.exists() {
                    let sz = std::fs::metadata(&out_file).map(|m| m.len()).ok();
                    (true, Some(out_file), sz)
                } else { (false, None, None) };
                if c != 0 {
                    code = c;
                    fail_count += 1;
                    line(&tx, format!("[XX] [{}/{}] Thất bại (mã {c}), chuyển mục tiếp theo.", step + 1, total));
                } else {
                    ok_count += 1;
                    line(&tx, format!("[OK] [{}/{}] Xong.", step + 1, total));
                }
                let _ = tx.send(GuiMsg::ItemDone(idx, ResultBlock {
                    success, out_dir, out_file: file_opt, size_bytes: size, windows, controls,
                }));
            }
            line(&tx, format!(
                "[{}] Tổng kết hàng đợi: {ok_count}/{total} thành công, {fail_count} thất bại.",
                if fail_count == 0 { "OK" } else { "!!" }
            ));
            let _ = dtx.send(code);
        });
    }

    fn open_drivers_modal(&mut self) {
        let detected = activex::detect_mcgspro_installs();
        for p in detected {
            if !self.driver_targets.iter().any(|(ep, _)| ep == &p) {
                self.driver_targets.push((p, true));
            }
        }
        if !self.update_checking {
            self.update_status.clear();
        }
        self.modal = Modal::Drivers;
    }

    fn selected_driver_targets(&self) -> Vec<PathBuf> {
        self.driver_targets
            .iter()
            .filter(|(_, checked)| *checked)
            .map(|(p, _)| p.clone())
            .collect()
    }

    fn spawn_driver_sync(&mut self) {
        if self.running || self.update_checking {
            self.modal = Modal::Drivers;
            return;
        }
        let targets = self.selected_driver_targets();
        if targets.is_empty() {
            self.update_status = "Chưa chọn thư mục cài McgsPro nào.".into();
            self.modal = Modal::Drivers;
            return;
        }
        self.update_status = "Đang kiểm tra & tải Driver/Plugin online…".into();
        self.update_checking = true;
        self.modal = Modal::Drivers;
        let (tx, rx) = channel::<GuiMsg>();
        self.rx = Some(rx);
        std::thread::spawn(move || {
            #[cfg(target_os = "windows")]
            {
                activex::ensure_into(&targets, &mut |l| {
                    let _ = tx.send(GuiMsg::DriverLine(l));
                });
                activex::sync_online_packs_into(&targets, None, &mut |l| {
                    let _ = tx.send(GuiMsg::DriverLine(l));
                });
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = targets;
                let _ = tx.send(GuiMsg::DriverLine(
                    "[!!] Cài Driver/Plugin McgsPro chỉ hỗ trợ trên Windows.".into(),
                ));
            }
            let _ = tx.send(GuiMsg::DriverDone);
        });
    }

    fn spawn_local_driver_install(&mut self, src_dir: PathBuf) {
        if self.running || self.update_checking {
            self.modal = Modal::Drivers;
            return;
        }
        let targets = self.selected_driver_targets();
        if targets.is_empty() {
            self.update_status = "Chưa chọn thư mục cài McgsPro nào.".into();
            self.modal = Modal::Drivers;
            return;
        }
        self.update_status = format!("Đang quét & nạp driver từ {}…", src_dir.display());
        self.update_checking = true;
        self.modal = Modal::Drivers;
        let (tx, rx) = channel::<GuiMsg>();
        self.rx = Some(rx);
        std::thread::spawn(move || {
            activex::install_local_drivers_into(&src_dir, &targets, &mut |l| {
                let _ = tx.send(GuiMsg::DriverLine(l));
            });
            let _ = tx.send(GuiMsg::DriverDone);
        });
    }

    fn spawn_update(&mut self) {
        if self.running || self.update_checking {
            self.modal = Modal::Update;
            return;
        }
        self.update_status = "Đang kiểm tra cập nhật…".into();
        self.update_checking = true;
        self.modal = Modal::Update;
        let (tx, rx) = channel::<GuiMsg>();
        self.rx = Some(rx);
        let (utx, urx) = channel::<String>();
        std::thread::spawn(move || {
            for l in urx {
                let _ = tx.send(GuiMsg::UpdateLine(l));
            }
            let _ = tx.send(GuiMsg::UpdateDone);
        });
        std::thread::spawn(move || update::check_and_update(utx));
    }

    fn open_activate_modal(&mut self) {
        self.menu = Menu::None;
        self.modal = Modal::Activate;
        if self.license.full && self.license.short_key.is_some() {
            self.spawn_usb_scan();
        }
    }

    fn spawn_usb_scan(&mut self) {
        if self.usb_scanning {
            return;
        }
        self.usb_scanning = true;
        let (tx, rx) = std::sync::mpsc::channel();
        self.usb_rx = Some(rx);
        std::thread::spawn(move || {
            let drives = license::list_usb_drives();
            let _ = tx.send(drives);
        });
    }

    fn spawn_activate(&mut self, key: String) {
        if self.auth_busy {
            return;
        }
        self.auth_busy = true;
        self.auth_busy_text = "Đang kiểm tra và kích hoạt bản quyền…".into();
        let (tx, rx) = std::sync::mpsc::channel();
        self.auth_rx = Some(rx);
        std::thread::spawn(move || {
            let res = license::activate(&key);
            let _ = tx.send(AuthMsg::Activated(res, false));
        });
    }

    fn spawn_activate_file(&mut self, path: PathBuf) {
        if self.auth_busy {
            return;
        }
        self.auth_busy = true;
        self.auth_busy_text = "Đang đọc và kích hoạt file .key…".into();
        let (tx, rx) = std::sync::mpsc::channel();
        self.auth_rx = Some(rx);
        std::thread::spawn(move || {
            let res = license::activate_from_file(&path);
            let _ = tx.send(AuthMsg::Activated(res, true));
        });
    }

    fn spawn_bind_usb(&mut self, short_key: String, drive: String, usb_id: String) {
        if self.auth_busy {
            return;
        }
        self.auth_busy = true;
        self.auth_busy_text = format!("Đang ghi khóa vào USB {drive}…");
        let (tx, rx) = std::sync::mpsc::channel();
        self.auth_rx = Some(rx);
        std::thread::spawn(move || {
            let res = license::bind_usb_online(&short_key, &drive, &usb_id);
            let _ = tx.send(AuthMsg::UsbBound(res));
        });
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let msgs: Vec<GuiMsg> = match &self.rx {
            Some(rx) => std::iter::from_fn(|| rx.try_recv().ok()).collect(),
            None => Vec::new(),
        };
        for msg in msgs {
            match msg {
                GuiMsg::Line(line) => self.push_log(line),
                GuiMsg::ItemStart(idx) => {
                    if let Some(item) = self.folders.get_mut(idx) {
                        item.status = ItemStatus::Running;
                    }
                }
                GuiMsg::ItemDone(idx, block) => {
                    if let Some(item) = self.folders.get_mut(idx) {
                        item.status = if block.success { ItemStatus::Done } else { ItemStatus::Failed };
                        item.out_dir = Some(block.out_dir.clone());
                        item.out_file = block.out_file.clone();
                    }
                    self.push_result(block);
                }
                GuiMsg::UpdateLine(line) => {
                    self.push_log(line.clone());
                    let clean = line
                        .trim_start_matches("[OK]")
                        .trim_start_matches("[!!]")
                        .trim_start_matches("[XX]")
                        .trim()
                        .to_string();
                    if !clean.is_empty() {
                        self.update_status = clean;
                    }
                }
                GuiMsg::UpdateDone => {
                    self.update_checking = false;
                }
                GuiMsg::DriverLine(line) => {
                    self.push_log(line.clone());
                    let clean = line
                        .trim_start_matches("[OK]")
                        .trim_start_matches("[!!]")
                        .trim_start_matches("[XX]")
                        .trim()
                        .to_string();
                    if !clean.is_empty() {
                        self.update_status = clean;
                    }
                }
                GuiMsg::DriverDone => {
                    self.update_checking = false;
                }
            }
        }
        if let Some(drx) = &self.done_rx {
            if let Ok(code) = drx.try_recv() {
                self.running = false;
                self.license = license::load_state();
                self.push_log(if code == 0 {
                    "[OK] Hoàn tất.".into()
                } else {
                    format!("[XX] Thất bại (mã {code}), xem log ở trên.")
                });
            }
        }
        if let Some(bg_rx) = &self.bg_update_rx {
            if let Ok(res) = bg_rx.try_recv() {
                self.available_update = res;
                self.bg_update_rx = None;
            }
        }
        if let Some(urx) = &self.usb_rx {
            if let Ok(drives) = urx.try_recv() {
                self.usb_drives = drives;
                self.usb_scanning = false;
                self.usb_rx = None;
            }
        }
        if let Some(arx) = &self.auth_rx {
            if let Ok(msg) = arx.try_recv() {
                self.auth_busy = false;
                self.auth_busy_text.clear();
                self.auth_rx = None;
                match msg {
                    AuthMsg::Activated(Ok(st), from_file) => {
                        let via_usb = st.active_via_usb.clone();
                        self.license = st;
                        self.key_input.clear();
                        self.modal = Modal::None;
                        if let Some(u) = via_usb {
                            self.push_log(if from_file {
                                format!("[OK] Đã kích hoạt USB Key từ file ({u}).")
                            } else {
                                format!("[OK] Kích hoạt USB Key thành công ({u}).")
                            });
                        } else {
                            self.push_log(if from_file {
                                "[OK] Đã kích hoạt bản đầy đủ từ file .key.".into()
                            } else {
                                "[OK] Kích hoạt thành công.".into()
                            });
                        }
                    }
                    AuthMsg::Activated(Err(e), _) => {
                        self.show_alert("Kích hoạt thất bại", e, true);
                    }
                    AuthMsg::UsbBound(Ok(path)) => {
                        self.show_alert(
                            "Ghi khóa USB thành công",
                            format!(
                                "Đã ghi file khóa vào {}.\nCắm USB này sang máy khác (không cần mạng) để sử dụng.",
                                path.display()
                            ),
                            false,
                        );
                    }
                    AuthMsg::UsbBound(Err(e)) => {
                        self.show_alert("Ghi khóa USB thất bại", e, true);
                    }
                }
            }
        }
        if self.running || self.update_checking || self.usb_scanning || self.auth_busy {
            ctx.request_repaint();
        }
    }

    fn handle_keys(&mut self, ctx: &egui::Context) {
        let kb = self.keys.clone();
        // Esc đóng modal/menu trước tiên.
        if kb.pressed(ctx, &kb.close) {
            if self.modal != Modal::None {
                self.close_locale_modal(false);
                self.modal = Modal::None;
                return;
            }
            if self.menu != Menu::None {
                self.menu = Menu::None;
                return;
            }
        }
        if self.modal != Modal::None {
            return;
        }
        // Log: bấm vào log rồi Ctrl+A chọn hết, Ctrl+C sao chép text thuần.
        let typing_now = ctx.memory(|m| m.focused().is_some());
        if self.log_focused && !typing_now {
            let (ctrl_a, copy) = ctx.input(|i| (
                i.modifiers.ctrl && i.key_pressed(egui::Key::A),
                i.events.iter().any(|e| matches!(e, egui::Event::Copy)),
            ));
            if ctrl_a {
                self.log_selected_all = true;
                return;
            }
            if copy && self.log_selected_all {
                ctx.copy_text(self.log_plain());
                self.log_selected_all = false;
                return;
            }
        }
        // Không kích hoạt phím tắt khi đang gõ key trong ô TextEdit.
        let typing = ctx.memory(|m| m.focused().is_some());
        let bare_key = |k: egui::Key| {
            !typing
                && ctx.input(|i| !i.modifiers.ctrl && !i.modifiers.shift && i.key_pressed(k))
        };
        if kb.pressed(ctx, &kb.menu_file) || bare_key(egui::Key::F) {
            self.menu = if self.menu == Menu::File { Menu::None } else { Menu::File };
        } else if kb.pressed(ctx, &kb.menu_activate) || bare_key(egui::Key::K) {
            self.open_activate_modal();
        } else if kb.pressed(ctx, &kb.menu_help) || bare_key(egui::Key::U) {
            self.menu = Menu::None;
            if !self.running {
                self.spawn_update();
            }
        } else if !typing && kb.pressed(ctx, &kb.choose_file) {
            self.menu = Menu::None;
            self.choose_files();
        } else if !typing && kb.pressed(ctx, &kb.choose_folder) {
            self.menu = Menu::None;
            self.choose_folders();
        } else if !typing && kb.pressed(ctx, &kb.run) {
            self.menu = Menu::None;
            self.spawn_run();
        } else if !typing && kb.pressed(ctx, &kb.copy_log) {
            self.copy_log(ctx);
        } else if !typing && kb.pressed(ctx, &kb.refresh) {
            self.menu = Menu::None;
            self.refresh_queue();
        } else if !typing && kb.pressed(ctx, &kb.clear_all) {
            self.menu = Menu::None;
            self.clear_all();
        } else if !typing && kb.pressed(ctx, &kb.clear_log) {
            self.log.clear();
            self.log_selected_all = false;
            if !self.running {
                self.progress_anim = 0.0;
            }
        } else if !typing && kb.pressed(ctx, &kb.open_output) {
            self.open_output();
        }
    }

    fn close_locale_modal(&mut self, changed: bool) {
        if self.locale_dont_ask {
            license::set_setting("locale_dont_ask", serde_json::Value::Bool(true));
        }
        if !changed {
            self.push_log(
                "[!!] Locale chưa phải zh-CN, bảng Recipe/báo lỗi có thể không hiện trong McgsPro.".into(),
            );
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.centered {
            if let Some(mon) = ctx.input(|i| i.viewport().monitor_size) {
                let size = ctx.input(|i| i.viewport().inner_rect.map(|r| r.size()))
                    .unwrap_or(Vec2::new(920.0, 620.0));
                let pos = Pos2::new(
                    ((mon.x - size.x) / 2.0).max(20.0),
                    ((mon.y - size.y) / 2.0).max(20.0),
                );
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(pos));
                self.centered = true;
            }
        }
        self.poll(ctx);
        self.handle_keys(ctx);

        let th = Theme::from_dark(self.dark_mode);
        th.apply_visuals(ctx);
        // Thanh cuộn rắn kiểu WinForms luôn rõ ràng khi có nội dung vượt khung.
        ctx.style_mut(|s| {
            s.spacing.scroll = egui::style::ScrollStyle::solid();
        });

        self.menu_bar(ctx, &th);
        self.status_bar(ctx, &th);

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(th.bg).inner_margin(Margin::same(12.0)))
            .show(ctx, |ui| {
                ui.horizontal_top(|ui| {
                    // Cột trái: WinForms GroupBoxes (có thanh cuộn dọc khi cửa sổ thấp).
                    ui.vertical(|ui| {
                        let side_w = 212.0;
                        ui.set_width(side_w);
                        egui::ScrollArea::vertical()
                            .id_salt("sidebar_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                        ui.set_width(side_w - 12.0);
                        // Group 1: Thao tác chính
                        let kb = self.keys.clone();
                        group_box(ui, &th, "Thao tác", |ui| {
                            let inner_w = ui.available_width();
                            if folder_button(ui, &th, inner_w, !self.running)
                                .on_hover_text(format!("Chọn thư mục backup ({})", keybindings::KeyBindings::label(&kb.choose_folder)))
                                .clicked()
                            {
                                self.choose_folders();
                            }
                            ui.add_space(6.0);
                            if file_mcp_button(ui, &th, inner_w, !self.running)
                                .on_hover_text(format!("Chọn file .MCP lẻ để gỡ mật khẩu ({})", keybindings::KeyBindings::label(&kb.choose_file)))
                                .clicked()
                            {
                                self.choose_files();
                            }
                            ui.add_space(6.0);
                            if run_button(ui, &th, inner_w, !self.running)
                                .on_hover_text(format!("Chạy các mục đã tích chọn ({})", keybindings::KeyBindings::label(&kb.run)))
                                .clicked()
                            {
                                self.spawn_run();
                            }
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let half_w = (inner_w - 6.0) / 2.0;
                                if side_button(ui, &th, half_w, "↻ Làm mới", !self.running)
                                    .on_hover_text(format!("Làm mới hàng đợi ({})", keybindings::KeyBindings::label(&kb.refresh)))
                                    .clicked()
                                {
                                    self.refresh_queue();
                                }
                                if side_button(ui, &th, half_w, "✕ Clear", !self.running)
                                    .on_hover_text(format!("Xóa toàn bộ hàng đợi và log ({})", keybindings::KeyBindings::label(&kb.clear_all)))
                                    .clicked()
                                {
                                    self.clear_all();
                                }
                            });
                        });

                        ui.add_space(10.0);

                        // Group 2: Thư mục xuất
                        group_box(ui, &th, "Thư mục xuất", |ui| {
                            let out_label = if self.output_dir.is_empty() {
                                "Chưa chọn".to_string()
                            } else {
                                shorten_path(&self.output_dir, 24)
                            };
                            let out_color = if self.output_dir.is_empty() { th.muted } else { th.info };
                            egui::Frame::none()
                                .fill(th.panel_alt)
                                .stroke(Stroke::new(1.0_f32, th.border))
                                .rounding(Rounding::same(2.0))
                                .inner_margin(Margin::symmetric(8.0, 5.0))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.add(egui::Label::new(txt(out_label, 11.5, out_color)).truncate())
                                        .on_hover_text(self.output_dir.clone());
                                });
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let half_w = (ui.available_width() - 6.0) / 2.0;
                                if compact_button(ui, &th, half_w, "Đổi…", true).clicked() {
                                    self.choose_output();
                                }
                                if compact_button(ui, &th, half_w, "Mở thư mục", true).clicked() {
                                    self.open_output();
                                }
                            });
                        });

                        ui.add_space(10.0);

                        // Group 3: Thống kê hàng đợi
                        let total = self.folders.len();
                        let waiting = self.folders.iter().filter(|f| f.status == ItemStatus::Waiting).count();
                        let done = self.folders.iter().filter(|f| f.status == ItemStatus::Done).count();
                        let failed = self.folders.iter().filter(|f| f.status == ItemStatus::Failed).count();
                        group_box(ui, &th, "Tổng quan hàng đợi", |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let half_w = (ui.available_width() - 6.0) / 2.0;
                                stat_tile(ui, &th, half_w, "Tổng", total, th.text);
                                stat_tile(ui, &th, half_w, "Chờ", waiting, th.muted);
                            });
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let half_w = (ui.available_width() - 6.0) / 2.0;
                                stat_tile(ui, &th, half_w, "Xong", done, th.success);
                                stat_tile(ui, &th, half_w, "Lỗi", failed, th.danger);
                            });
                        });
                            });
                    });

                    ui.add_space(10.0);

                    // Cột phải: Hàng đợi trên, Tiến độ & Kết quả dưới.
                    ui.vertical(|ui| {
                        self.queue_view(ui, &th);
                        ui.add_space(10.0);
                        self.log_view(ui, &th);
                    });
                });
            });

        self.menu_dropdown(ctx, &th);
        self.modal_view(ctx, &th);
    }
}

impl App {
    fn menu_bar(&mut self, ctx: &egui::Context, th: &Theme) {
        egui::TopBottomPanel::top("menu_bar")
            .frame(
                egui::Frame::none()
                    .fill(th.bar)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .inner_margin(Margin::symmetric(8.0, 5.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    let file_selected = self.menu == Menu::File;
                    let file_btn = egui::Button::new(txt("Tệp(F)", 12.5, th.text))
                        .fill(if file_selected { th.hover_bg } else { Color32::TRANSPARENT })
                        .stroke(if file_selected { Stroke::new(1.0_f32, th.accent) } else { Stroke::NONE })
                        .rounding(Rounding::same(2.0));
                    if ui.add(file_btn).clicked() {
                        self.menu = if file_selected { Menu::None } else { Menu::File };
                    }

                    let act_selected = self.modal == Modal::Activate;
                    let act_btn = egui::Button::new(txt("Kích hoạt(K)", 12.5, th.text))
                        .fill(if act_selected { th.hover_bg } else { Color32::TRANSPARENT })
                        .stroke(if act_selected { Stroke::new(1.0_f32, th.accent) } else { Stroke::NONE })
                        .rounding(Rounding::same(2.0));
                    if ui.add(act_btn).clicked() {
                        self.open_activate_modal();
                    }

                    let upd_selected = self.modal == Modal::Update;
                    let upd_btn = egui::Button::new(txt("Cập nhật(U)", 12.5, if self.running { th.muted } else { th.text }))
                        .fill(if upd_selected { th.hover_bg } else { Color32::TRANSPARENT })
                        .stroke(if upd_selected { Stroke::new(1.0_f32, th.accent) } else { Stroke::NONE })
                        .rounding(Rounding::same(2.0));
                    if ui.add_enabled(!self.running, upd_btn).clicked() {
                        self.menu = Menu::None;
                        self.spawn_update();
                    }
                    if let Some((ver, kind, _)) = &self.available_update {
                        let (badge_txt, badge_fg, badge_bg, tip) = match kind {
                            update::UpdateKind::Patch => (
                                "Vá lỗi",
                                th.warning,
                                th.warning_bg,
                                format!("Có bản vá lỗi v{ver} — bấm Cập nhật(U) để nâng cấp"),
                            ),
                            update::UpdateKind::Feature => (
                                "Mới",
                                th.accent,
                                th.hover_bg,
                                format!("Có phiên bản mới v{ver} — bấm Cập nhật(U) để nâng cấp"),
                            ),
                        };
                        let badge = egui::Button::new(txt(badge_txt, 10.5, badge_fg))
                            .fill(badge_bg)
                            .stroke(Stroke::new(1.0_f32, badge_fg))
                            .rounding(Rounding::same(2.0));
                        if ui.add_enabled(!self.running, badge).on_hover_text(tip).clicked() {
                            self.menu = Menu::None;
                            self.spawn_update();
                        }
                    }

                    let drv_selected = self.modal == Modal::Drivers;
                    let drv_btn = egui::Button::new(txt("Driver/Plugin(D)", 12.5, if self.running { th.muted } else { th.text }))
                        .fill(if drv_selected { th.hover_bg } else { Color32::TRANSPARENT })
                        .stroke(if drv_selected { Stroke::new(1.0_f32, th.accent) } else { Stroke::NONE })
                        .rounding(Rounding::same(2.0));
                    if ui.add_enabled(!self.running, drv_btn).clicked() {
                        self.menu = Menu::None;
                        self.open_drivers_modal();
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;

                        // Nút chuyển chế độ Sáng / Tối chuẩn WinForms (tự lưu config)
                        if theme_toggle_button(ui, th).clicked() {
                            self.dark_mode = !self.dark_mode;
                            license::set_setting("dark_mode", serde_json::Value::Bool(self.dark_mode));
                        }

                        // Badge trạng thái bản quyền (góc vuông WinForms)
                        let (dot, bg, label) = if self.license.full {
                            let lbl = if self.license.active_via_usb.is_some() {
                                "Đã kích hoạt (USB)"
                            } else {
                                "Đã kích hoạt"
                            };
                            (th.success, th.success_bg, lbl)
                        } else {
                            (th.warning, th.warning_bg, "Chưa kích hoạt")
                        };
                        egui::Frame::none()
                            .fill(bg)
                            .stroke(Stroke::new(1.0_f32, dot.gamma_multiply(0.55)))
                            .rounding(Rounding::same(2.0))
                            .inner_margin(Margin::symmetric(7.0, 2.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(7.0), egui::Sense::hover());
                                    ui.painter().circle_filled(rect.center(), 3.0, dot);
                                    ui.label(txt_b(label, 11.5, dot));
                                });
                            });
                    });
                });
            });
    }

    fn status_bar(&self, ctx: &egui::Context, th: &Theme) {
        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                egui::Frame::none()
                    .fill(th.bar)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .inner_margin(Margin::symmetric(10.0, 4.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(note) = self.latest_notice() {
                        let note_color = if note.starts_with("[XX]") {
                            th.danger
                        } else if note.starts_with("[!!]") {
                            th.warning
                        } else {
                            th.muted
                        };
                        let clean = note
                            .trim_start_matches("[OK]")
                            .trim_start_matches("[!!]")
                            .trim_start_matches("[XX]")
                            .trim();
                        ui.add(egui::Label::new(txt(shorten_path(clean, 80), 11.5, note_color)).truncate())
                            .on_hover_text(clean);
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(txt(format!("v{}", env!("CARGO_PKG_VERSION")), 11.5, th.muted));
                    });
                });
            });
    }

    fn latest_notice(&self) -> Option<&str> {
        self.log.iter().rev().find_map(|entry| match entry {
            LogEntry::Line(s) => {
                let clean = s
                    .trim_start_matches("[OK]")
                    .trim_start_matches("[!!]")
                    .trim_start_matches("[XX]")
                    .trim();
                if clean.starts_with("Thư mục xuất:")
                    || clean.starts_with("Chọn thư mục backup")
                    || clean.starts_with("Component bảng Recipe/báo lỗi: đã đủ")
                {
                    None
                } else {
                    Some(s.as_str())
                }
            }
            LogEntry::Result(_) => None,
        })
    }

    fn menu_item(
        &mut self,
        ui: &mut egui::Ui,
        th: &Theme,
        label: &str,
        shortcut: &str,
        enabled: bool,
    ) -> bool {
        let width = ui.available_width();
        let (rect, resp) =
            ui.allocate_exact_size(Vec2::new(width, 28.0), egui::Sense::click());
        if resp.hovered() && enabled {
            ui.painter().rect_filled(rect, Rounding::same(3.0), th.hover_bg);
        }
        let color = if enabled { th.text } else { th.muted };
        ui.painter().text(
            Pos2::new(rect.min.x + 10.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            FontId::new(13.0, FontFamily::Proportional),
            color,
        );
        if !shortcut.is_empty() {
            ui.painter().text(
                Pos2::new(rect.max.x - 10.0, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                shortcut,
                FontId::new(11.5, FontFamily::Proportional),
                th.muted,
            );
        }
        enabled && resp.clicked()
    }

    fn menu_dropdown(&mut self, ctx: &egui::Context, th: &Theme) {
        if self.menu == Menu::None || self.modal != Modal::None {
            self.menu_rect = None;
            return;
        }
        let kb = self.keys.clone();
        let mut close = false;
        let area = egui::Area::new(egui::Id::new("menu_dropdown"))
            .fixed_pos(Pos2::new(8.0, 32.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(th.panel)
                    .stroke(Stroke::new(1.0_f32, th.border_strong))
                    .rounding(Rounding::same(2.0))
                    .inner_margin(Margin::same(4.0))
                    .show(ui, |ui| {
                        ui.set_min_width(268.0);
                        if self.menu == Menu::File {
                            if self.menu_item(
                                ui,
                                th,
                                "Chọn thư mục…",
                                &keybindings::KeyBindings::label(&kb.choose_folder),
                                !self.running,
                            ) {
                                close = true;
                                self.choose_folders();
                            }
                            if self.menu_item(
                                ui,
                                th,
                                "Chọn file .MCP lẻ…",
                                &keybindings::KeyBindings::label(&kb.choose_file),
                                !self.running,
                            ) {
                                close = true;
                                self.choose_files();
                            }
                            if self.menu_item(
                                ui,
                                th,
                                "Chạy mục đã tích chọn",
                                &keybindings::KeyBindings::label(&kb.run),
                                !self.running,
                            ) {
                                close = true;
                                self.spawn_run();
                            }
                            ui.separator();
                            if self.menu_item(ui, th, "Đổi thư mục xuất…", "", true) {
                                close = true;
                                self.choose_output();
                            }
                            if self.menu_item(
                                ui,
                                th,
                                "Mở thư mục kết quả",
                                &keybindings::KeyBindings::label(&kb.open_output),
                                true,
                            ) {
                                close = true;
                                self.open_output();
                            }
                            ui.separator();
                            if self.menu_item(
                                ui,
                                th,
                                "Làm mới hàng đợi",
                                &keybindings::KeyBindings::label(&kb.refresh),
                                !self.running,
                            ) {
                                close = true;
                                self.refresh_queue();
                            }
                            if self.menu_item(
                                ui,
                                th,
                                "Sao chép log",
                                &keybindings::KeyBindings::label(&kb.copy_log),
                                true,
                            ) {
                                close = true;
                                self.copy_log(ctx);
                            }
                            if self.menu_item(
                                ui,
                                th,
                                "Xóa tất cả",
                                &keybindings::KeyBindings::label(&kb.clear_all),
                                !self.running,
                            ) {
                                close = true;
                                self.clear_all();
                            }
                            if self.menu_item(
                                ui,
                                th,
                                "Xóa kết quả",
                                &keybindings::KeyBindings::label(&kb.clear_log),
                                true,
                            ) {
                                close = true;
                                self.log.clear();
                                self.log_selected_all = false;
                                if !self.running {
                                    self.progress_anim = 0.0;
                                }
                            }
                            ui.separator();
                            if self.menu_item(ui, th, "Thoát", "", true) {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }
                        }
                    });
            });
        self.menu_rect = Some(area.response.rect);
        if close {
            self.menu = Menu::None;
            return;
        }
        // Bấm ra ngoài dropdown (và ngoài thanh menu) thì đóng.
        let clicked_outside = ctx.input(|i| {
            i.pointer.any_click()
                && i.pointer
                    .interact_pos()
                    .map(|p| p.y > 34.0 && !area.response.rect.contains(p))
                    .unwrap_or(false)
        });
        if clicked_outside {
            self.menu = Menu::None;
        }
    }

    fn queue_view(&mut self, ui: &mut egui::Ui, th: &Theme) {
        let total = self.folders.len();
        let selected_count = self.folders.iter().filter(|f| f.selected).count();
        let mut remove_idx: Option<usize> = None;

        egui::Frame::none()
            .fill(th.panel)
            .stroke(Stroke::new(1.0_f32, th.border))
            .rounding(Rounding::same(2.0))
            .inner_margin(Margin::same(10.0))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(txt_b("Hàng đợi xử lý", 13.0, th.text));
                    if total > 0 {
                        ui.add_space(6.0);
                        let mut all_selected = selected_count == total;
                        if ui
                            .add_enabled(!self.running, egui::Checkbox::new(&mut all_selected, txt("Chọn tất cả", 11.5, th.muted)))
                            .changed()
                        {
                            for item in &mut self.folders {
                                item.selected = all_selected;
                            }
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        pill_badge(
                            ui,
                            &format!("Đã chọn {selected_count}/{total}"),
                            if selected_count > 0 { th.accent } else { th.muted },
                            th.panel_alt,
                            th.border,
                        );
                    });
                });
                ui.add_space(6.0);

                if self.folders.is_empty() {
                    egui::Frame::none()
                        .fill(th.panel_alt)
                        .stroke(Stroke::new(1.0_f32, th.border))
                        .rounding(Rounding::same(2.0))
                        .inner_margin(Margin::symmetric(10.0, 10.0))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(txt("Trống", 12.5, th.muted));
                        });
                    return;
                }

                let rows = self.folders.len().min(5);
                egui::ScrollArea::vertical()
                    .id_salt("queue_scroll")
                    .max_height(rows as f32 * 40.0 + 6.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (idx, item) in self.folders.iter_mut().enumerate() {
                            let (accent, badge_bg, status_label) = match item.status {
                                ItemStatus::Waiting => (
                                    if item.selected { th.muted } else { th.border_strong },
                                    th.panel_alt,
                                    if item.selected { "Chờ chạy" } else { "Bỏ qua" },
                                ),
                                ItemStatus::Running => (th.accent, th.warning_bg, "Đang chạy…"),
                                ItemStatus::Done => (th.success, th.success_bg, "✓ Xong"),
                                ItemStatus::Failed => (th.danger, th.danger_bg, "✕ Lỗi"),
                            };
                            let is_mcp = item.is_mcp_file();
                            let row_resp = egui::Frame::none()
                                .fill(th.panel_alt)
                                .stroke(Stroke::new(1.0_f32, th.border))
                                .rounding(Rounding::same(2.0))
                                .inner_margin(Margin { left: 10.0, right: 8.0, top: 5.0, bottom: 5.0 })
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.add_enabled(!self.running, egui::Checkbox::new(&mut item.selected, ""));
                                        pill_badge(
                                            ui,
                                            if is_mcp { ".MCP" } else { "Backup" },
                                            if is_mcp { th.info } else { th.muted },
                                            th.panel,
                                            th.border,
                                        );
                                        let name_color = if item.selected { th.text } else { th.muted };
                                        ui.label(txt_b(item.name(), 12.5, name_color))
                                            .on_hover_text(item.path.clone());
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                let del_btn = egui::Button::new(txt("✕", 11.5, if !self.running { th.danger } else { th.muted }))
                                                    .fill(Color32::TRANSPARENT)
                                                    .stroke(Stroke::new(1.0_f32, th.border))
                                                    .rounding(Rounding::same(2.0))
                                                    .min_size(Vec2::new(22.0, 22.0));
                                                if ui
                                                    .add_enabled(!self.running, del_btn)
                                                    .on_hover_text("Xóa mục này khỏi hàng đợi")
                                                    .clicked()
                                                {
                                                    remove_idx = Some(idx);
                                                }
                                                ui.add_space(4.0);
                                                pill_badge(
                                                    ui,
                                                    status_label,
                                                    accent,
                                                    badge_bg,
                                                    accent.gamma_multiply(0.45),
                                                );
                                                if item.status == ItemStatus::Done {
                                                    if let Some(f) = &item.out_file {
                                                        ui.add_space(6.0);
                                                        ui.label(txt(
                                                            shorten_path(&f.to_string_lossy(), 36),
                                                            11.5,
                                                            th.info,
                                                        ))
                                                        .on_hover_text(f.to_string_lossy().into_owned());
                                                    }
                                                }
                                            },
                                        );
                                    });
                                });
                            // Thanh nhấn màu bên trái từng hàng đợi
                            let strip = Rect::from_min_max(
                                row_resp.response.rect.min,
                                Pos2::new(row_resp.response.rect.min.x + 3.5, row_resp.response.rect.max.y),
                            );
                            ui.painter().rect_filled(strip, Rounding::same(2.0), accent);
                            ui.add_space(4.0);
                        }
                    });
            });

        if let Some(idx) = remove_idx {
            if idx < self.folders.len() {
                let removed = self.folders.remove(idx);
                self.push_log(format!("[OK] Đã xóa khỏi hàng đợi: {}", removed.name()));
                if self.folders.is_empty() && !self.running {
                    self.progress_anim = 0.0;
                }
            }
        }
    }

    fn log_view(&mut self, ui: &mut egui::Ui, th: &Theme) {
        // Khu vực Tiến độ & Kết quả: chỉ hiển thị thanh tiến độ chạy đến 100%
        // rồi trả về thẻ KẾT QUẢ kèm 2 nút mở thư mục / mở file .MCP.
        let total = self.folders.iter().filter(|f| f.selected).count();
        let finished = self
            .folders
            .iter()
            .filter(|f| f.selected && matches!(f.status, ItemStatus::Done | ItemStatus::Failed))
            .count();
        let has_failed = self.folders.iter().any(|f| f.selected && f.status == ItemStatus::Failed);
        let running_item = self.folders.iter().find(|f| f.status == ItemStatus::Running);
        let has_results = self.log.iter().any(|e| matches!(e, LogEntry::Result(_)));

        // Tính phần trăm tiến độ thuần UI (không chạm logic xử lý).
        let target_progress = if self.running {
            if total == 0 {
                0.5_f32
            } else {
                let base = finished as f32 / total as f32;
                let ceiling = ((finished + 1).min(total) as f32 - 0.06) / total as f32;
                let ceiling = ceiling.max(base).min(0.96);
                let dt = ui.ctx().input(|i| i.unstable_dt).clamp(0.001, 0.1);
                let next = self.progress_anim.max(base) + (ceiling - self.progress_anim.max(base)) * (1.0 - (-dt * 1.6).exp());
                next.clamp(0.02, 0.96)
            }
        } else if (total > 0 && finished == total) || has_results {
            1.0_f32
        } else if total > 0 && finished > 0 {
            finished as f32 / total as f32
        } else {
            0.0_f32
        };
        self.progress_anim = target_progress;
        if self.running {
            ui.ctx().request_repaint();
        }

        let height = ui.available_height();
        let mut open_dir: Option<PathBuf> = None;
        let mut open_mcp: Option<PathBuf> = None;
        let mut do_copy = false;
        let mut do_clear_log = false;

        let frame_resp = egui::Frame::none()
            .fill(th.panel)
            .stroke(Stroke::new(1.0_f32, if self.log_focused { th.accent } else { th.border }))
            .rounding(Rounding::same(2.0))
            .inner_margin(Margin::same(10.0))
            .show(ui, |ui| {
                ui.set_min_height((height - 20.0).max(120.0));
                ui.set_min_width(ui.available_width());

                // Header của khung Tiến trình
                ui.horizontal(|ui| {
                    ui.label(txt_b("Tiến trình", 13.0, th.text));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if mini_header_button(ui, th, "Xóa kết quả", !self.log.is_empty()).clicked() {
                            do_clear_log = true;
                        }
                        if mini_header_button(ui, th, "Sao chép log", !self.log.is_empty()).clicked() {
                            do_copy = true;
                        }
                    });
                });
                ui.add_space(8.0);

                // Thanh tiến độ 0% -> 100%
                let pct = (self.progress_anim * 100.0).round() as u32;
                let (bar_color, progress_caption) = if self.running {
                    let cur = running_item
                        .map(|f| format!("Đang xử lý: {} ({}/{})", f.name(), (finished + 1).min(total.max(1)), total.max(1)))
                        .unwrap_or_else(|| "Đang xử lý…".to_string());
                    (th.accent, cur)
                } else if pct >= 100 {
                    if has_failed {
                        (th.danger, "Hoàn tất (có lỗi)".to_string())
                    } else {
                        (th.success, "Hoàn tất".to_string())
                    }
                } else {
                    (th.muted, "Chưa chạy".to_string())
                };

                egui::Frame::none()
                    .fill(th.panel_alt)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .rounding(Rounding::same(2.0))
                    .inner_margin(Margin::symmetric(10.0, 8.0))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(txt(progress_caption, 12.0, th.text));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(txt_b(format!("{pct}%"), 12.5, bar_color));
                            });
                        });
                        ui.add_space(6.0);
                        let bar_w = ui.available_width();
                        let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 8.0), egui::Sense::hover());
                        let p = ui.painter();
                        p.rect_filled(bar_rect, Rounding::same(2.0), th.progress_track);
                        if self.progress_anim > 0.0 {
                            let fill_w = (bar_rect.width() * self.progress_anim.clamp(0.0, 1.0)).max(4.0);
                            let fill_rect = Rect::from_min_size(bar_rect.min, Vec2::new(fill_w, bar_rect.height()));
                            p.rect_filled(fill_rect, Rounding::same(2.0), bar_color);
                        }
                    });

                ui.add_space(8.0);

                // Vùng hiển thị thẻ KẾT QUẢ (không in từng dòng log chi tiết)
                egui::Frame::none()
                    .fill(th.log_bg)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .rounding(Rounding::same(2.0))
                    .inner_margin(Margin::same(10.0))
                    .show(ui, |ui| {
                        ui.set_min_height(ui.available_height().max(70.0));
                        ui.set_min_width(ui.available_width());
                        egui::ScrollArea::vertical()
                            .id_salt("log_scroll")
                            .auto_shrink([false, false])
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 8.0;
                                let mut rendered_any = false;
                                for entry in &self.log {
                                    if let LogEntry::Result(r) = entry {
                                        rendered_any = true;
                                        let accent = if r.success { th.success } else { th.danger };
                                        let badge_bg = if r.success { th.success_bg } else { th.danger_bg };
                                        let card = egui::Frame::none()
                                            .fill(th.panel)
                                            .stroke(Stroke::new(1.0_f32, th.border))
                                            .rounding(Rounding::same(2.0))
                                            .inner_margin(Margin { left: 14.0, right: 12.0, top: 10.0, bottom: 10.0 })
                                            .show(ui, |ui| {
                                                ui.set_min_width(ui.available_width());
                                                ui.horizontal(|ui| {
                                                    pill_badge(
                                                        ui,
                                                        if r.success { "✓ KẾT QUẢ: THÀNH CÔNG" } else { "✕ KẾT QUẢ: THẤT BẠI" },
                                                        accent,
                                                        badge_bg,
                                                        accent.gamma_multiply(0.45),
                                                    );
                                                });
                                                ui.add_space(6.0);
                                                ui.horizontal_wrapped(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 6.0;
                                                    ui.label(txt("Thư mục xuất:", 12.0, th.muted));
                                                    ui.label(txt(r.out_dir.to_string_lossy().into_owned(), 12.0, th.info));
                                                });
                                                match &r.out_file {
                                                    Some(f) => {
                                                        let name = f
                                                            .file_name()
                                                            .map(|n| n.to_string_lossy().into_owned())
                                                            .unwrap_or_default();
                                                        let mut meta = Vec::new();
                                                        if let Some(b) = r.size_bytes {
                                                            meta.push(format!("{:.2} MB", b as f64 / 1_048_576.0).replace('.', ","));
                                                        }
                                                        if let Some(w) = r.windows {
                                                            meta.push(format!("{w} cửa sổ"));
                                                        }
                                                        if let Some(c) = r.controls {
                                                            meta.push(format!("{c} control"));
                                                        }
                                                        ui.horizontal_wrapped(|ui| {
                                                            ui.spacing_mut().item_spacing.x = 6.0;
                                                            ui.label(txt("File xuất:", 12.0, th.muted));
                                                            ui.label(txt_b(name, 12.0, th.info));
                                                            for m in meta {
                                                                pill_badge(ui, &m, th.muted, th.panel_alt, th.border);
                                                            }
                                                        });
                                                    }
                                                    None => {
                                                        ui.horizontal(|ui| {
                                                            ui.label(txt("File xuất:", 12.0, th.muted));
                                                            ui.label(txt("không có", 12.0, th.muted));
                                                        });
                                                    }
                                                }
                                                ui.add_space(8.0);
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 8.0;
                                                    let dir_btn = egui::Button::new(txt_b("Mở thư mục kết quả", 12.0, th.accent))
                                                        .fill(th.panel_alt)
                                                        .stroke(Stroke::new(1.0_f32, th.accent))
                                                        .rounding(Rounding::same(2.0))
                                                        .min_size(Vec2::new(0.0, 28.0));
                                                    if ui.add(dir_btn).clicked() {
                                                        open_dir = Some(r.out_dir.clone());
                                                    }
                                                    if let Some(f) = &r.out_file {
                                                        let mcp_btn = egui::Button::new(txt_b("Mở file .MCP", 12.0, th.accent_text))
                                                            .fill(th.accent)
                                                            .stroke(Stroke::NONE)
                                                            .rounding(Rounding::same(2.0))
                                                            .min_size(Vec2::new(0.0, 28.0));
                                                        if ui.add(mcp_btn).clicked() {
                                                            open_mcp = Some(f.clone());
                                                        }
                                                    }
                                                });
                                            });
                                        let strip = Rect::from_min_max(
                                            card.response.rect.min,
                                            Pos2::new(card.response.rect.min.x + 4.0, card.response.rect.max.y),
                                        );
                                        ui.painter().rect_filled(strip, Rounding::same(2.0), accent);
                                    }
                                }
                                if !rendered_any {
                                    ui.add_space(16.0);
                                    ui.vertical_centered(|ui| {
                                        let msg = if self.running {
                                            "Đang chạy…"
                                        } else {
                                            "Chưa có kết quả"
                                        };
                                        ui.label(txt(msg, 12.5, th.muted));
                                    });
                                }
                            });
                    });
            });

        // Không interact() phủ toàn khung để 2 nút trong thẻ KẾT QUẢ luôn nhận click bình thường.
        let clicked_in_log = ui.ctx().input(|i| {
            i.pointer.any_click()
                && i.pointer
                    .interact_pos()
                    .map(|p| frame_resp.response.rect.contains(p))
                    .unwrap_or(false)
        });
        if clicked_in_log {
            self.log_focused = true;
            ui.ctx().memory_mut(|m| m.surrender_focus(egui::Id::NULL));
        }
        if do_copy {
            self.copy_log(ui.ctx());
        }
        if do_clear_log {
            self.log.clear();
            self.log_selected_all = false;
            if !self.running {
                self.progress_anim = 0.0;
            }
        }
        if let Some(d) = open_dir { open_folder(&d); }
        if let Some(f) = open_mcp { open_file(&f); }
    }

    fn modal_view(&mut self, ctx: &egui::Context, th: &Theme) {
        if self.modal == Modal::None {
            return;
        }
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("modal_dim"))
            .fixed_pos(screen.min)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                let (rect, _) =
                    ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    Rounding::ZERO,
                    Color32::from_black_alpha(if th.dark { 150 } else { 90 }),
                );
            });
        let title = match self.modal {
            Modal::Locale => "Chưa đúng locale".to_string(),
            Modal::Activate => "Kích hoạt bản quyền".to_string(),
            Modal::Update => "Kiểm tra cập nhật".to_string(),
            Modal::Drivers => "Bổ sung Driver / Plugin cho McgsPro".to_string(),
            Modal::Alert => self.alert_title.clone(),
            Modal::None => String::new(),
        };
        // Window đặt trên Order::Tooltip để luôn nổi TRÊN lớp mờ modal_dim (Order::Foreground),
        // đảm bảo nút Đóng và mọi nút trong modal bấm được bình thường.
        egui::Window::new(title)
            .order(egui::Order::Tooltip)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                egui::Frame::none()
                    .fill(th.panel)
                    .stroke(Stroke::new(1.0_f32, th.border_strong))
                    .rounding(Rounding::same(3.0))
                    .inner_margin(Margin::same(16.0)),
            )
            .show(ctx, |ui| {
                let min_w = if self.modal == Modal::Activate { 390.0 } else { 340.0 };
                let max_w = if self.modal == Modal::Activate { 430.0 } else { 400.0 };
                ui.set_min_width(min_w);
                ui.set_max_width(max_w);
                ui.vertical_centered(|ui| {
                match self.modal {
                    Modal::Locale => {
                        ui.label(txt(
                            format!(
                                "Máy này đang để locale {}. McgsPro cần Chinese (Simplified) thì bảng Recipe và báo lỗi mới hiện đúng.",
                                self.locale_name
                            ),
                            13.0,
                            th.text,
                        ));
                        ui.add_space(10.0);
                        ui.checkbox(
                            &mut self.locale_dont_ask,
                            txt("Không hỏi lại lần sau", 12.5, th.muted),
                        );
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            let w = (ui.available_width() - 8.0) / 2.0;
                            if modal_button(ui, th, w, "Đổi giúp tôi", true, true).clicked() {
                                self.close_locale_modal(true);
                                self.modal = Modal::None;
                                match locale::change_to_zh_cn_and_restart() {
                                    Ok(()) => self.push_log(
                                        "[!!] Đang đổi locale sang zh-CN (cần bấm Yes ở hộp quyền quản trị). Máy sẽ khởi động lại sau 30 giây, hủy bằng lệnh shutdown /a.".into(),
                                    ),
                                    Err(e) => {
                                        self.show_alert("Lỗi", format!("Không đổi được locale: {e}"), true);
                                    }
                                }
                            }
                            if modal_button(ui, th, w, "Để sau", false, true).clicked() {
                                self.close_locale_modal(false);
                                self.modal = Modal::None;
                            }
                        });
                    }
                    Modal::Activate => {
                        let dialog_w = ui.available_width();
                        if self.auth_busy {
                            ui.add_space(10.0);
                            ui.add(egui::Spinner::new().size(24.0).color(th.accent));
                            ui.add_space(10.0);
                            ui.label(txt(self.auth_busy_text.clone(), 12.5, th.text));
                            ui.add_space(14.0);
                            modal_button(ui, th, dialog_w, "Đang xử lý…", false, false);
                        } else if self.license.full {
                            ui.add_space(2.0);
                            if let Some(usb_info) = &self.license.active_via_usb {
                                ui.label(txt_b(format!("✓ Đã kích hoạt (USB: {usb_info})"), 13.0, th.success));
                            } else {
                                ui.label(txt_b("✓ Đã kích hoạt bản đầy đủ", 13.0, th.success));
                            }
                            ui.add_space(3.0);
                            if let Some(days) = self.license.days_remaining() {
                                ui.label(txt(format!("Thời hạn: còn {days} ngày"), 12.0, th.muted));
                            } else {
                                ui.label(txt("Thời hạn: Vĩnh viễn", 12.0, th.muted));
                            }
                            if let Some(sk) = self.license.short_key.clone() {
                                ui.add_space(10.0);
                                egui::Frame::none()
                                    .fill(th.panel_alt)
                                    .stroke(Stroke::new(1.0_f32, th.border_strong))
                                    .rounding(Rounding::same(2.0))
                                    .inner_margin(Margin::same(10.0))
                                    .show(ui, |ui| {
                                        ui.set_min_width(dialog_w - 22.0);
                                        ui.horizontal(|ui| {
                                            ui.label(txt_b("USB Key (dùng offline)", 12.0, th.text));
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                if mini_header_button(ui, th, "Quét lại", !self.usb_scanning).clicked() {
                                                    self.spawn_usb_scan();
                                                }
                                            });
                                        });
                                        ui.add_space(6.0);
                                        ui.separator();
                                        ui.add_space(6.0);
                                        if self.usb_scanning {
                                            ui.horizontal(|ui| {
                                                ui.add(egui::Spinner::new().size(15.0).color(th.accent));
                                                ui.label(txt("Đang quét ổ USB…", 11.5, th.muted));
                                            });
                                        } else {
                                            let drives = self.usb_drives.clone();
                                            if drives.is_empty() {
                                                ui.label(txt("Chưa phát hiện ổ USB nào đang cắm.", 11.5, th.muted));
                                            } else {
                                                for u in drives {
                                                    egui::Frame::none()
                                                        .fill(th.panel)
                                                        .stroke(Stroke::new(1.0_f32, th.border))
                                                        .rounding(Rounding::same(2.0))
                                                        .inner_margin(Margin::symmetric(8.0, 6.0))
                                                        .show(ui, |ui| {
                                                            ui.set_min_width(ui.available_width());
                                                            ui.horizontal(|ui| {
                                                                ui.label(txt_b(
                                                                    format!("{}  {}", u.drive, shorten_path(&u.model, 22)),
                                                                    12.0,
                                                                    th.text,
                                                                ));
                                                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                                    if let Some(uid) = u.usb_id.clone() {
                                                                        let btn = egui::Button::new(txt_b("Ghi khóa", 11.5, th.accent_text))
                                                                            .fill(th.accent)
                                                                            .stroke(Stroke::NONE)
                                                                            .rounding(Rounding::same(2.0))
                                                                            .min_size(Vec2::new(76.0, 24.0));
                                                                        if ui.add(btn).clicked() {
                                                                            self.spawn_bind_usb(sk.clone(), u.drive.clone(), uid);
                                                                        }
                                                                    } else {
                                                                        ui.label(txt("Thiếu Serial", 11.0, th.warning));
                                                                    }
                                                                });
                                                            });
                                                        });
                                                    ui.add_space(4.0);
                                                }
                                            }
                                        }
                                    });
                            }
                            ui.add_space(12.0);
                            if modal_button(ui, th, dialog_w, "Đóng", false, true).clicked() {
                                self.modal = Modal::None;
                            }
                        } else {
                            ui.label(txt("Nhập mã bản quyền hoặc chọn file .key:", 12.0, th.muted));
                            ui.add_space(6.0);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.key_input)
                                    .hint_text("MCGS-XXXX-XXXX-XXXX")
                                    .desired_width(dialog_w - 8.0),
                            );
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let half_w = (dialog_w - 6.0) / 2.0;
                                if modal_button(ui, th, half_w, "Kích hoạt", true, true).clicked() {
                                    self.spawn_activate(self.key_input.clone());
                                }
                                if modal_button(ui, th, half_w, "Chọn file .key…", false, true).clicked() {
                                    if let Some(p) = rfd::FileDialog::new()
                                        .add_filter("MCGS License Key (*.key)", &["key", "txt"])
                                        .pick_file()
                                    {
                                        self.spawn_activate_file(p);
                                    }
                                }
                            });
                            ui.add_space(10.0);
                            ui.separator();
                            ui.add_space(6.0);
                            ui.horizontal(|ui| {
                                ui.label(txt("Mã máy:", 11.5, th.muted));
                                ui.label(txt_b(self.license.machine_id.clone(), 11.5, th.accent));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if mini_header_button(ui, th, "Sao chép", true).clicked() {
                                        ctx.copy_text(self.license.machine_id.clone());
                                    }
                                });
                            });
                            ui.add_space(10.0);
                            if modal_button(ui, th, dialog_w, "Đóng", false, true).clicked() {
                                self.modal = Modal::None;
                            }
                        }
                    }
                    Modal::Update => {
                        ui.add_space(6.0);
                        if self.update_checking {
                            ui.add(egui::Spinner::new().size(24.0).color(th.accent));
                            ui.add_space(8.0);
                        }
                        ui.label(txt(self.update_status.clone(), 13.0, th.text));
                        ui.add_space(16.0);
                        if modal_button(ui, th, ui.available_width(), "Đóng", true, !self.update_checking).clicked() {
                            self.modal = Modal::None;
                        }
                    }
                    Modal::Drivers => {
                        ui.label(txt("Bản cài McgsPro đích:", 12.5, th.muted));
                        ui.add_space(4.0);
                        if self.driver_targets.is_empty() {
                            ui.label(txt("Chưa tìm thấy thư mục cài McgsPro trên máy.", 12.5, th.warning));
                        } else {
                            for (path, checked) in &mut self.driver_targets {
                                let lbl = path.display().to_string().replace(r"\\?\", "");
                                ui.checkbox(checked, txt(lbl, 12.5, th.text));
                            }
                        }
                        ui.add_space(6.0);
                        if modal_button(ui, th, ui.available_width(), "Thêm thư mục McgsPro…", false, !self.update_checking).clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_folder() {
                                if let Some(root) = activex::resolve_install_root(&p) {
                                    let canon = root.canonicalize().unwrap_or(root);
                                    if let Some(item) = self.driver_targets.iter_mut().find(|(ep, _)| ep == &canon) {
                                        item.1 = true;
                                    } else {
                                        self.driver_targets.push((canon, true));
                                    }
                                    self.update_status.clear();
                                } else {
                                    self.update_status = "Thư mục vừa chọn không chứa McgsSetPro.exe.".into();
                                }
                            }
                        }
                        ui.add_space(10.0);
                        let has_target = self.driver_targets.iter().any(|(_, c)| *c);
                        let btn_w = (ui.available_width() - 8.0) * 0.5;
                        let mut pick_local_clicked = false;
                        let mut sync_online_clicked = false;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            if modal_button(ui, th, btn_w, "Cập nhật Online", true, !self.update_checking && has_target).clicked() {
                                sync_online_clicked = true;
                            }
                            if modal_button(ui, th, btn_w, "Cập nhật Thủ công", true, !self.update_checking && has_target).clicked() {
                                pick_local_clicked = true;
                            }
                        });
                        if sync_online_clicked {
                            self.spawn_driver_sync();
                        }
                        if pick_local_clicked {
                            let mut dlg = rfd::FileDialog::new();
                            if !self.local_driver_dir.is_empty() && Path::new(&self.local_driver_dir).is_dir() {
                                dlg = dlg.set_directory(&self.local_driver_dir);
                            }
                            if let Some(src_dir) = dlg.pick_folder() {
                                let s = src_dir.display().to_string();
                                self.local_driver_dir = s.clone();
                                license::set_setting("local_driver_dir", serde_json::Value::String(s));
                                self.spawn_local_driver_install(src_dir);
                            }
                        }
                        if self.update_checking || !self.update_status.is_empty() {
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                if self.update_checking {
                                    ui.add(egui::Spinner::new().size(18.0).color(th.accent));
                                    ui.add_space(6.0);
                                }
                                ui.label(txt(self.update_status.clone(), 12.5, th.text));
                            });
                        }
                        ui.add_space(14.0);
                        if modal_button(ui, th, ui.available_width(), "Đóng", false, !self.update_checking).clicked() {
                            self.modal = Modal::None;
                        }
                    }
                    Modal::Alert => {
                        ui.add_space(4.0);
                        let color = if self.alert_is_error { th.danger } else { th.text };
                        ui.label(txt(self.alert_message.clone(), 13.0, color));
                        ui.add_space(16.0);
                        if modal_button(ui, th, ui.available_width(), "Đóng", true, true).clicked() {
                            self.modal = Modal::None;
                        }
                    }
                    Modal::None => {}
                }
                });
            });
    }
}

/// Nút modal với chữ luôn căn giữa tuyệt đối (góc vuông WinForms).
fn modal_button(
    ui: &mut egui::Ui,
    th: &Theme,
    width: f32,
    label: &str,
    primary: bool,
    enabled: bool,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(width.max(80.0), 32.0),
        if enabled { egui::Sense::click() } else { egui::Sense::hover() },
    );
    let p = ui.painter();
    let (fill, stroke, text_color) = if primary {
        let f = if !enabled {
            th.accent_disabled
        } else if resp.hovered() {
            th.accent_hover
        } else {
            th.accent
        };
        (f, Stroke::NONE, th.accent_text)
    } else {
        let f = if resp.hovered() && enabled { th.hover_bg } else { th.panel_alt };
        (f, Stroke::new(1.0_f32, th.border_strong), if enabled { th.text } else { th.muted })
    };
    p.rect_filled(rect, Rounding::same(2.0), fill);
    if stroke != Stroke::NONE {
        p.rect_stroke(rect, Rounding::same(2.0), stroke);
    }
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        FontId::new(12.5, FontFamily::Name("bold".into())),
        text_color,
    );
    resp
}

/// Khung nhóm kiểu WinForms GroupBox.
fn group_box(ui: &mut egui::Ui, th: &Theme, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(th.panel)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(2.0))
        .inner_margin(Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(txt_b(title, 12.0, th.muted));
            ui.add_space(6.0);
            body(ui);
        });
}

/// Thẻ badge nhỏ dạng WinForms phẳng.
fn pill_badge(ui: &mut egui::Ui, label: &str, text_color: Color32, fill: Color32, border: Color32) {
    egui::Frame::none()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(2.0))
        .inner_margin(Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(txt_b(label, 11.0, text_color));
        });
}

/// Ô thống kê nhỏ trong sidebar.
fn stat_tile(ui: &mut egui::Ui, th: &Theme, width: f32, label: &str, count: usize, color: Color32) {
    egui::Frame::none()
        .fill(th.panel_alt)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(2.0))
        .inner_margin(Margin::symmetric(8.0, 5.0))
        .show(ui, |ui| {
            ui.set_min_width((width - 18.0).max(40.0));
            ui.vertical(|ui| {
                ui.label(txt(label, 10.5, th.muted));
                ui.label(txt_b(count.to_string(), 14.5, color));
            });
        });
}

/// Nút chuyển chế độ Sáng / Tối phẳng chuẩn WinForms.
fn theme_toggle_button(ui: &mut egui::Ui, th: &Theme) -> egui::Response {
    let label = if th.dark { "Sáng" } else { "Tối" };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(56.0, 22.0), egui::Sense::click());
    let p = ui.painter();
    let fill = if resp.hovered() { th.hover_bg } else { th.panel_alt };
    p.rect_filled(rect, Rounding::same(2.0), fill);
    p.rect_stroke(rect, Rounding::same(2.0), Stroke::new(1.0_f32, th.border_strong));
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        FontId::new(11.5, FontFamily::Proportional),
        th.text,
    );
    resp.on_hover_text(if th.dark {
        "Chuyển sang giao diện Sáng"
    } else {
        "Chuyển sang giao diện Tối"
    })
}

/// Nút nhỏ trong header khung Tiến trình.
fn mini_header_button(ui: &mut egui::Ui, th: &Theme, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(txt(label, 11.5, if enabled { th.text } else { th.muted }))
        .fill(th.panel_alt)
        .stroke(Stroke::new(1.0_f32, th.border_strong))
        .rounding(Rounding::same(2.0))
        .min_size(Vec2::new(0.0, 24.0));
    ui.add_enabled(enabled, btn)
}

/// Nút nhỏ 2 cột trong thẻ Thư mục xuất.
fn compact_button(ui: &mut egui::Ui, th: &Theme, width: f32, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(txt(label, 11.5, if enabled { th.text } else { th.muted }))
        .fill(th.panel_alt)
        .stroke(Stroke::new(1.0_f32, th.border_strong))
        .rounding(Rounding::same(2.0))
        .min_size(Vec2::new(width, 26.0));
    ui.add_enabled(enabled, btn)
}

/// Nút cột trái (Làm mới / Clear).
fn side_button(ui: &mut egui::Ui, th: &Theme, width: f32, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(txt(label, 12.0, if enabled { th.text } else { th.muted }))
        .fill(th.panel_alt)
        .stroke(Stroke::new(1.0_f32, th.border_strong))
        .rounding(Rounding::same(2.0))
        .min_size(Vec2::new(width, 30.0));
    ui.add_enabled(enabled, btn)
}

/// Nút Chọn thư mục chuẩn WinForms (icon đường nét đơn sắc).
fn folder_button(ui: &mut egui::Ui, th: &Theme, width: f32, enabled: bool) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, 34.0), egui::Sense::click());
    let p = ui.painter();
    let fill = if resp.hovered() && enabled { th.hover_bg } else { th.panel_alt };
    let border = if resp.hovered() && enabled { th.accent } else { th.border_strong };
    let fg = if enabled { th.text } else { th.muted };
    p.rect_filled(rect, Rounding::same(2.0), fill);
    p.rect_stroke(rect, Rounding::same(2.0), Stroke::new(1.0_f32, border));
    let label_w = 112.0;
    let icon_x = rect.center().x - label_w / 2.0;
    let cy = rect.center().y;
    let body = Rect::from_min_size(Pos2::new(icon_x, cy - 5.0), Vec2::new(16.0, 11.0));
    p.rect_stroke(body, Rounding::same(1.0), Stroke::new(1.3_f32, fg));
    p.line_segment(
        [Pos2::new(icon_x, cy - 5.0), Pos2::new(icon_x + 6.5, cy - 7.5)],
        Stroke::new(1.3_f32, fg),
    );
    p.line_segment(
        [Pos2::new(icon_x + 6.5, cy - 7.5), Pos2::new(icon_x + 9.0, cy - 5.0)],
        Stroke::new(1.3_f32, fg),
    );
    p.text(
        Pos2::new(icon_x + 22.0, cy),
        egui::Align2::LEFT_CENTER,
        "Chọn thư mục",
        FontId::new(12.5, FontFamily::Name("bold".into())),
        fg,
    );
    resp
}

/// Nút Chọn file .MCP lẻ chuẩn WinForms (icon tài liệu nét mảnh đơn sắc).
fn file_mcp_button(ui: &mut egui::Ui, th: &Theme, width: f32, enabled: bool) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, 34.0), egui::Sense::click());
    let p = ui.painter();
    let fill = if resp.hovered() && enabled { th.hover_bg } else { th.panel_alt };
    let border = if resp.hovered() && enabled { th.accent } else { th.border_strong };
    let fg = if enabled { th.text } else { th.muted };
    p.rect_filled(rect, Rounding::same(2.0), fill);
    p.rect_stroke(rect, Rounding::same(2.0), Stroke::new(1.0_f32, border));
    let label_w = 114.0;
    let icon_x = rect.center().x - label_w / 2.0;
    let cy = rect.center().y;
    let doc = Rect::from_min_size(Pos2::new(icon_x + 2.0, cy - 7.0), Vec2::new(12.0, 14.0));
    p.rect_stroke(doc, Rounding::same(1.0), Stroke::new(1.3_f32, fg));
    p.line_segment(
        [Pos2::new(icon_x + 4.5, cy - 2.0), Pos2::new(icon_x + 11.5, cy - 2.0)],
        Stroke::new(1.2_f32, fg),
    );
    p.line_segment(
        [Pos2::new(icon_x + 4.5, cy + 2.0), Pos2::new(icon_x + 9.5, cy + 2.0)],
        Stroke::new(1.2_f32, fg),
    );
    p.text(
        Pos2::new(icon_x + 21.0, cy),
        egui::Align2::LEFT_CENTER,
        "Chọn file .MCP",
        FontId::new(12.5, FontFamily::Name("bold".into())),
        fg,
    );
    resp
}

/// Nút CHẠY chính chuẩn WinForms (1 màu nhấn xanh hệ thống).
fn run_button(ui: &mut egui::Ui, th: &Theme, width: f32, enabled: bool) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, 36.0), egui::Sense::click());
    let p = ui.painter();
    let fill = if !enabled {
        th.accent_disabled
    } else if resp.hovered() {
        th.accent_hover
    } else {
        th.accent
    };
    p.rect_filled(rect, Rounding::same(2.0), fill);
    let cy = rect.center().y;
    let cx = rect.center().x - 28.0;
    p.add(egui::Shape::convex_polygon(
        vec![
            Pos2::new(cx, cy - 5.5),
            Pos2::new(cx + 9.5, cy),
            Pos2::new(cx, cy + 5.5),
        ],
        th.accent_text,
        Stroke::NONE,
    ));
    p.text(
        Pos2::new(cx + 16.0, cy),
        egui::Align2::LEFT_CENTER,
        "CHẠY",
        FontId::new(13.5, FontFamily::Name("bold".into())),
        th.accent_text,
    );
    resp
}

fn create_app(
    cc: &eframe::CreationContext<'_>,
) -> Result<Box<dyn eframe::App>, Box<dyn std::error::Error + Send + Sync>> {
    // Be Vietnam Pro cho tiếng Việt; DejaVu fallback chữ Trung trong log.
    let mut fonts = egui::FontDefinitions::default();
    let add = |fonts: &mut egui::FontDefinitions, name: &str, bytes: &'static [u8]| {
        fonts
            .font_data
            .insert(name.to_owned(), egui::FontData::from_static(bytes).into());
    };
    add(&mut fonts, "be-regular", include_bytes!("../assets/BeVietnamPro-Regular.ttf"));
    add(&mut fonts, "be-bold", include_bytes!("../assets/BeVietnamPro-Bold.ttf"));
    add(&mut fonts, "dejavu", include_bytes!("../assets/DejaVuSans.ttf"));
    add(&mut fonts, "dejavu-mono", include_bytes!("../assets/DejaVuSansMono.ttf"));
    let family = |fonts: &mut egui::FontDefinitions, fam: FontFamily, list: &[&str]| {
        fonts
            .families
            .insert(fam, list.iter().map(|s| s.to_string()).collect());
    };
    family(&mut fonts, FontFamily::Proportional, &["be-regular", "dejavu"]);
    family(&mut fonts, FontFamily::Monospace, &["dejavu-mono", "dejavu"]);
    family(&mut fonts, FontFamily::Name("bold".into()), &["be-bold", "dejavu"]);
    cc.egui_ctx.set_fonts(fonts);
    Ok(Box::new(App::default()))
}

// ------------------------------------------------- log / lỗi khởi động
// Bản Windows là GUI subsystem (không mở terminal trống). Mọi lỗi
// khởi động/panic ghi vào mcgs-recovery-tool.log cạnh exe và hiện
// hộp thoại, thay vì crash im lặng.

fn log_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("mcgs-recovery-tool.log");
        }
    }
    std::env::temp_dir().join("mcgs-recovery-tool.log")
}

fn write_log(msg: &str) {
    use std::io::Write;
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path())
    {
        let _ = writeln!(f, "[{secs}] {msg}");
    }
    eprintln!("{msg}");
}

#[cfg(target_os = "windows")]
fn show_error_box(text: &str) {
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: *mut std::ffi::c_void, text: *const u16, caption: *const u16, ty: u32) -> i32;
    }
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let body = wide(&format!(
        "{text}\n\nChi tiết đã ghi vào:\n{}",
        log_path().display()
    ));
    let caption = wide("MCGS Recovery Tool - Lỗi");
    unsafe {
        MessageBoxW(std::ptr::null_mut(), body.as_ptr(), caption.as_ptr(), 0x10);
    }
}
#[cfg(not(target_os = "windows"))]
fn show_error_box(_text: &str) {}

/// GUI subsystem không có console; khi chạy CLI từ terminal thì gắn
/// lại console của tiến trình cha để println hiện ra.
#[cfg(target_os = "windows")]
fn attach_parent_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(pid: i32) -> i32;
    }
    unsafe {
        AttachConsole(-1);
    }
}
#[cfg(not(target_os = "windows"))]
fn attach_parent_console() {}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "?".into());
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "panic không rõ".into());
        let msg = format!("PANIC tại {loc}: {payload}");
        write_log(&msg);
        show_error_box(&msg);
    }));
}

#[cfg(target_os = "windows")]
mod early_log {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleFileNameW(module: *mut std::ffi::c_void, buf: *mut u16, size: u32) -> u32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            sec: *mut std::ffi::c_void,
            disposition: u32,
            flags: u32,
            template: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
        fn SetFilePointerEx(
            file: *mut std::ffi::c_void,
            dist: i64,
            new_pos: *mut i64,
            method: u32,
        ) -> i32;
        fn WriteFile(
            file: *mut std::ffi::c_void,
            buf: *const u8,
            len: u32,
            written: *mut u32,
            overlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
    }

    extern "C" fn early_init() {
        unsafe {
            let mut buf = [0u16; 1024];
            let n = GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), 1024);
            if n == 0 || n >= 1000 {
                return;
            }
            // Cắt tên exe, thay bằng mcgs-recovery-tool.log cạnh exe.
            let mut end = n as usize;
            while end > 0 && buf[end - 1] != b'\\' as u16 && buf[end - 1] != b'/' as u16 {
                end -= 1;
            }
            // Không cấp phát heap trong initializer: ghi thẳng vào buf.
            for (i, c) in b"mcgs-recovery-tool.log".iter().enumerate() {
                buf[end + i] = *c as u16;
            }
            buf[end + 22] = 0;
            // GENERIC_WRITE | FILE_APPEND_DATA, OPEN_ALWAYS, share read/write.
            let h = CreateFileW(
                buf.as_ptr(),
                0x4000_0004,
                0x3,
                std::ptr::null_mut(),
                4,
                0x80,
                std::ptr::null_mut(),
            );
            if h.is_null() || h as isize == -1 {
                return;
            }
            SetFilePointerEx(h, 0, std::ptr::null_mut(), 2); // FILE_END
            let msg = b"[early] loader/static-init OK, chuan bi vao main\r\n";
            let mut written = 0u32;
            WriteFile(h, msg.as_ptr(), msg.len() as u32, &mut written, std::ptr::null_mut());
            CloseHandle(h);
        }
    }

    #[used]
    #[link_section = ".CRT$XCU"]
    static EARLY_INIT: extern "C" fn() = early_init;
}

fn main() {
    // Dòng log đầu tiên trong main, trước mọi thứ khác.
    write_log(&format!(
        "main() v{} args={:?}",
        env!("CARGO_PKG_VERSION"),
        std::env::args().skip(1).collect::<Vec<_>>()
    ));
    install_panic_hook();
    anti_debug_check();
    // Dọn .old.exe/.new.exe còn lại sau cập nhật: thử lại trong
    // thread nền vì bản cũ có thể chưa thoát, file còn khóa.
    update::cleanup_leftovers();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|a| a.as_str()) == Some("--selftest") {
        attach_parent_console();
        println!("SELFTEST OK v{} | {}", env!("CARGO_PKG_VERSION"), runtime::status_line());
        write_log("selftest OK (loader + main chay duoc, chua mo GUI)");
        return;
    }
    if !args.is_empty() {
        attach_parent_console();
        std::process::exit(cli(&args));
    }
    write_log("Mo giao dien (glow/OpenGL)");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([920.0, 620.0])
            .with_min_inner_size([760.0, 500.0])
            .with_title("MCGS Recovery Tool"),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    match eframe::run_native("MCGS Recovery Tool", options, Box::new(create_app)) {
        Ok(()) => write_log("Giao diện đóng bình thường."),
        Err(e) => {
            let msg = format!(
                "Không mở được giao diện đồ họa (OpenGL): {e}\n\
                 Thử cập nhật driver đồ họa, hoặc chạy CHAY-TOOL.bat để xem log."
            );
            write_log(&msg);
            show_error_box(&msg);
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod ui_tests {
    use super::*;

    #[test]
    fn shorten_keeps_head_tail() {
        assert_eq!(shorten_path("E:\\a\\b", 34), "E:\\a\\b");
        let long = "E:\\keo quy\\Customer_Tool\\DT\\yeu cau tao tool\\upload";
        let short = shorten_path(long, 34);
        assert!(short.chars().count() <= 34);
        assert!(short.contains('…'));
        assert!(short.ends_with("upload"));
    }

    #[test]
    fn result_plain_text() {
        let r = ResultBlock {
            success: true,
            out_dir: PathBuf::from("E:\\out\\khong upload"),
            out_file: Some(PathBuf::from("E:\\out\\khong upload\\recovered.mcp")),
            size_bytes: Some(4_792_320),
            windows: Some(41),
            controls: Some(2312),
        };
        let plain = LogEntry::Result(r).plain();
        assert!(plain.contains("KẾT QUẢ: THÀNH CÔNG"));
        assert!(plain.contains("recovered.mcp (4,57 MB · 41 cửa sổ · 2312 control)"));
        assert!(plain.starts_with("===="));
    }

    #[test]
    fn output_mcp_filename_includes_compat_tag_or_fallback() {
        assert_eq!(
            output_mcp_filename("E:\\backups\\Backup1", "goc-3.5.2_mo-muot-3.5.2_ep-chay-3.3.6"),
            "Backup1_goc-3.5.2_mo-muot-3.5.2_ep-chay-3.3.6.mcp"
        );
        assert_eq!(
            output_mcp_filename("E:\\backups\\test2 loi", "goc-3.3.6_mo-muot-3.3.6-3.5.2"),
            "test2_loi_goc-3.3.6_mo-muot-3.3.6-3.5.2.mcp"
        );
        assert_eq!(output_mcp_filename("E:\\backups\\x", ""), "recovered.mcp");
    }

    #[test]
    fn log_layout_colors() {
        let job = log_layout("[OK] Đã chọn: E:\\keo quy\\upload");
        assert_eq!(job.sections[0].format.color, GREEN);
        assert!(job.sections.iter().any(|sec| sec.format.color == PATH_BLUE));
        let job = log_layout("[XX] Thất bại");
        assert_eq!(job.sections[0].format.color, RED);
        let job = log_layout("[!!] Cảnh báo");
        assert_eq!(job.sections[0].format.color, YELLOW);
    }
}
