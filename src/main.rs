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

fn recover_one(input:&str,out_root:&Path,reserved:&mut Vec<PathBuf>,tx:&Sender<String>,replace_plugins:bool,reset_password:bool) -> (i32, PathBuf) {
    // Tự bổ sung component ActiveX còn thiếu + cảnh báo locale
    // (chạy 1 lần/tiến trình, các lần sau lấy cảnh báo đã lưu).
    let env_warnings=activex::ensure(&mut |l|{let _=tx.send(l);});
    let st=license::load_state();
    if !st.full && st.demo_remaining()==0 {
        let _=tx.send("[XX] Bản dùng thử đã hết lượt. Vào menu Kích hoạt(K) để nhập key.".into());
        return (3, out_root.to_path_buf());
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
    core_args.extend([
        input.into(),
        out.join("recovered.mcp").to_string_lossy().into_owned(),
        out.join("bao-cao-khoi-phuc.md").to_string_lossy().into_owned()]);
    let code=run_core(&core_args,tx);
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
    (code, out)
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
                recover_one(&rest[0],&PathBuf::from(&rest[1]),&mut reserved,&tx,replace,reset).0 }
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
                    let (c,_out)=recover_one(input,&out_root,&mut reserved,&tx,replace,reset);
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
            bg: Color32::from_rgb(0xf3, 0xf4, 0xf6),
            bar: Color32::from_rgb(0xff, 0xff, 0xff),
            panel: Color32::from_rgb(0xff, 0xff, 0xff),
            panel_alt: Color32::from_rgb(0xf8, 0xfa, 0xfc),
            border: Color32::from_rgb(0xd1, 0xd5, 0xdb),
            border_strong: Color32::from_rgb(0x9c, 0xa3, 0xaf),
            text: Color32::from_rgb(0x11, 0x18, 0x27),
            muted: Color32::from_rgb(0x6b, 0x72, 0x80),
            accent: Color32::from_rgb(0x00, 0x67, 0xc0),
            accent_hover: Color32::from_rgb(0x00, 0x5a, 0x9e),
            accent_text: Color32::WHITE,
            accent_disabled: Color32::from_rgb(0x93, 0xc5, 0xfd),
            success: Color32::from_rgb(0x15, 0x80, 0x3d),
            success_bg: Color32::from_rgb(0xdc, 0xfc, 0xe7),
            warning: Color32::from_rgb(0xb4, 0x53, 0x09),
            warning_bg: Color32::from_rgb(0xfe, 0xf3, 0xc7),
            danger: Color32::from_rgb(0xb9, 0x1c, 0x1c),
            danger_bg: Color32::from_rgb(0xfe, 0xe2, 0xe2),
            info: Color32::from_rgb(0x03, 0x69, 0xa1),
            log_bg: Color32::from_rgb(0xf9, 0xfa, 0xfb),
            progress_track: Color32::from_rgb(0xe5, 0xe7, 0xeb),
            hover_bg: Color32::from_rgb(0xe5, 0xe7, 0xeb),
            active_bg: Color32::from_rgb(0xd1, 0xd5, 0xdb),
        }
    }

    fn dark() -> Self {
        Self {
            dark: true,
            bg: Color32::from_rgb(0x1b, 0x1e, 0x24),
            bar: Color32::from_rgb(0x14, 0x17, 0x1c),
            panel: Color32::from_rgb(0x24, 0x28, 0x30),
            panel_alt: Color32::from_rgb(0x2c, 0x31, 0x3c),
            border: Color32::from_rgb(0x36, 0x3c, 0x47),
            border_strong: Color32::from_rgb(0x4b, 0x53, 0x63),
            text: Color32::from_rgb(0xec, 0xef, 0xf4),
            muted: Color32::from_rgb(0x94, 0xa3, 0xb8),
            accent: Color32::from_rgb(0xf5, 0xa6, 0x23),
            accent_hover: Color32::from_rgb(0xff, 0xb7, 0x3d),
            accent_text: Color32::from_rgb(0x14, 0x17, 0x1c),
            accent_disabled: Color32::from_rgb(0x7c, 0x58, 0x1a),
            success: Color32::from_rgb(0x4a, 0xde, 0x80),
            success_bg: Color32::from_rgb(0x14, 0x33, 0x22),
            warning: Color32::from_rgb(0xfb, 0xbf, 0x24),
            warning_bg: Color32::from_rgb(0x3a, 0x2b, 0x10),
            danger: Color32::from_rgb(0xf8, 0x71, 0x71),
            danger_bg: Color32::from_rgb(0x3b, 0x18, 0x1a),
            info: Color32::from_rgb(0x60, 0xa5, 0xfa),
            log_bg: Color32::from_rgb(0x12, 0x15, 0x1a),
            progress_track: Color32::from_rgb(0x2d, 0x33, 0x3f),
            hover_bg: Color32::from_rgb(0x31, 0x37, 0x44),
            active_bg: Color32::from_rgb(0x3c, 0x43, 0x52),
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
        visuals.widgets.inactive.bg_fill = self.panel;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, self.border);
        visuals.widgets.hovered.bg_fill = self.hover_bg;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, self.border_strong);
        visuals.widgets.active.bg_fill = self.active_bg;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, self.accent);
        visuals.selection.bg_fill = self.accent;
        visuals.selection.stroke = Stroke::new(1.0_f32, self.accent_text);
        visuals.window_rounding = Rounding::same(6.0);
        visuals.menu_rounding = Rounding::same(4.0);
        for w in [
            &mut visuals.widgets.noninteractive,
            &mut visuals.widgets.inactive,
            &mut visuals.widgets.hovered,
            &mut visuals.widgets.active,
            &mut visuals.widgets.open,
        ] {
            w.rounding = Rounding::same(4.0);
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
    Activate,
    Help,
}

#[derive(Clone, Copy, PartialEq)]
enum Modal {
    None,
    Locale,
    About,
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
    usb_drives: Vec<license::UsbDriveInfo>,
    usb_scanned: bool,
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
            dark_mode: false,
            progress_anim: 0.0,
            usb_drives: Vec::new(),
            usb_scanned: false,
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

    fn refresh_queue(&mut self) {
        if self.running { return; }
        if self.folders.is_empty() {
            self.push_log("[!!] Hàng đợi trống, chưa có thư mục nào để làm mới.".into());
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
            return;
        }
        if self.output_dir.trim().is_empty() {
            // Chọn đường dẫn xuất một lần, tool nhớ luôn.
            self.choose_output();
            if self.output_dir.trim().is_empty() {
                self.push_log("[!!] Chưa chọn thư mục xuất.".into());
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
                let scan_info = std::sync::Arc::new(std::sync::Mutex::new((None::<u64>, None::<u64>)));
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
                            if let Ok(mut g) = info2.lock() {
                                *g = (v["windows"].as_u64(), v["controls"].as_u64());
                            }
                            let _ = tx2.send(GuiMsg::Line(format!(
                                "[OK] Quét: {} · {} object · {} cửa sổ · {} control · {} biến",
                                get("mode_vi"), get("objects"), get("windows"),
                                get("controls"), get("variables")
                            )));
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
                let (windows, controls) = scan_info.lock().map(|g| *g).unwrap_or((None, None));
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
                let (c, out_dir) = recover_one(path, &out_root, &mut reserved, &core_tx, false, true);
                drop(core_tx);
                let _ = fwd2.join();
                let out_file = out_dir.join("recovered.mcp");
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

    fn spawn_update(&mut self) {
        if self.running {
            return;
        }
        let (tx, rx) = channel::<GuiMsg>();
        self.rx = Some(rx);
        let (utx, urx) = channel::<String>();
        std::thread::spawn(move || {
            for l in urx { let _ = tx.send(GuiMsg::Line(l)); }
        });
        std::thread::spawn(move || update::check_and_update(utx));
    }

    fn open_guide(&mut self) {
        let names = [
            "Huong-dan-MCGS-Recovery-Tool.pdf",
            "Huong-dan-MCGS-Recovery-Tool.docx",
            "huong-dan.pdf",
        ];
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                for name in names {
                    let p = dir.join(name);
                    if p.exists() {
                        open_folder(&p);
                        self.push_log(format!("[OK] Mở hướng dẫn: {}", p.display()));
                        return;
                    }
                }
            }
        }
        self.push_log(
            "[!!] Chưa có file hướng dẫn kèm theo (đặt Huong-dan-MCGS-Recovery-Tool.pdf cạnh file tool).".into(),
        );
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
        if self.running {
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
        if kb.pressed(ctx, &kb.menu_file) {
            self.menu = if self.menu == Menu::File { Menu::None } else { Menu::File };
        } else if kb.pressed(ctx, &kb.menu_activate) {
            self.menu = if self.menu == Menu::Activate { Menu::None } else { Menu::Activate };
        } else if kb.pressed(ctx, &kb.menu_help) {
            self.menu = if self.menu == Menu::Help { Menu::None } else { Menu::Help };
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
                                "Chưa chọn thư mục xuất".to_string()
                            } else {
                                shorten_path(&self.output_dir, 28)
                            };
                            let out_color = if self.output_dir.is_empty() { th.muted } else { th.info };
                            egui::Frame::none()
                                .fill(th.panel_alt)
                                .stroke(Stroke::new(1.0_f32, th.border))
                                .rounding(Rounding::same(4.0))
                                .inner_margin(Margin::symmetric(8.0, 6.0))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.label(txt(out_label, 11.5, out_color))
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
                    ui.spacing_mut().item_spacing.x = 4.0;
                    for (menu, label) in [
                        (Menu::File, "Tệp(F)"),
                        (Menu::Activate, "Kích hoạt(K)"),
                        (Menu::Help, "Trợ giúp(H)"),
                    ] {
                        let selected = self.menu == menu;
                        let btn = egui::Button::new(txt(label, 13.0, th.text))
                            .fill(if selected { th.hover_bg } else { Color32::TRANSPARENT })
                            .stroke(if selected {
                                Stroke::new(1.0_f32, th.border)
                            } else {
                                Stroke::NONE
                            })
                            .rounding(Rounding::same(4.0));
                        if ui.add(btn).clicked() {
                            self.menu = if selected { Menu::None } else { menu };
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;

                        // Nút chuyển chế độ Sáng / Tối chuẩn WinForms
                        if theme_toggle_button(ui, th).clicked() {
                            self.dark_mode = !self.dark_mode;
                        }

                        // Badge trạng thái bản quyền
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
                            .stroke(Stroke::new(1.0_f32, dot.gamma_multiply(0.45)))
                            .rounding(Rounding::same(10.0))
                            .inner_margin(Margin::symmetric(8.0, 2.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                                    ui.painter().circle_filled(rect.center(), 3.5, dot);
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
                    let (dot_color, state_text) = if self.running {
                        (th.accent, "Đang xử lý…")
                    } else if self.folders.iter().any(|f| f.status == ItemStatus::Failed) {
                        (th.danger, "Hoàn tất (có lỗi)")
                    } else if self.folders.iter().any(|f| f.status == ItemStatus::Done) {
                        (th.success, "Hoàn tất")
                    } else {
                        (th.muted, "Sẵn sàng")
                    };
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                    ui.painter().circle_filled(rect.center(), 3.5, dot_color);
                    ui.label(txt_b(state_text, 11.5, th.text));

                    // Thông báo ngắn mới nhất (kích hoạt, sao chép, cập nhật, cảnh báo...)
                    if let Some(note) = self.latest_notice() {
                        ui.label(txt("|", 11.5, th.border_strong));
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
                        ui.label(txt(shorten_path(clean, 72), 11.5, note_color))
                            .on_hover_text(clean);
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(txt(format!("v{}", env!("CARGO_PKG_VERSION")), 11.5, th.muted));
                        ui.label(txt("|", 11.5, th.border_strong));
                        let mode_lbl = if self.dark_mode { "Giao diện: Tối" } else { "Giao diện: Sáng" };
                        ui.label(txt(mode_lbl, 11.5, th.muted));
                    });
                });
            });
    }

    fn latest_notice(&self) -> Option<&str> {
        self.log.iter().rev().find_map(|entry| match entry {
            LogEntry::Line(s) => Some(s.as_str()),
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
        let x = match self.menu {
            Menu::File => 8.0,
            Menu::Activate => 68.0,
            Menu::Help => 160.0,
            Menu::None => 0.0,
        };
        let kb = self.keys.clone();
        let mut close = false;
        let area = egui::Area::new(egui::Id::new("menu_dropdown"))
            .fixed_pos(Pos2::new(x, 34.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(th.panel)
                    .stroke(Stroke::new(1.0_f32, th.border_strong))
                    .rounding(Rounding::same(6.0))
                    .shadow(egui::epaint::Shadow {
                        offset: Vec2::new(0.0, 4.0),
                        blur: 10.0,
                        spread: 0.0,
                        color: Color32::from_black_alpha(if th.dark { 120 } else { 45 }),
                    })
                    .inner_margin(Margin::same(6.0))
                    .show(ui, |ui| {
                        ui.set_min_width(272.0);
                        match self.menu {
                            Menu::File => {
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
                                let out_label = if self.output_dir.is_empty() {
                                    "Thư mục xuất…".to_string()
                                } else {
                                    format!("Thư mục xuất…  {}", shorten_path(&self.output_dir, 24))
                                };
                                if self.menu_item(ui, th, &out_label, "", true) {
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
                                    "Clear (xóa hàng đợi + log)",
                                    &keybindings::KeyBindings::label(&kb.clear_all),
                                    !self.running,
                                ) {
                                    close = true;
                                    self.progress_anim = 0.0;
                                    self.clear_all();
                                }
                                if self.menu_item(
                                    ui,
                                    th,
                                    "Xóa log",
                                    &keybindings::KeyBindings::label(&kb.clear_log),
                                    true,
                                ) {
                                    close = true;
                                    self.log.clear();
                                    self.log_selected_all = false;
                                }
                                ui.separator();
                                if self.menu_item(ui, th, "Thoát", "", true) {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                            Menu::Activate => {
                                ui.set_min_width(316.0);
                                ui.horizontal(|ui| {
                                    ui.label(txt("Mã máy:", 12.0, th.muted));
                                    ui.label(txt_b(self.license.machine_id.clone(), 12.0, th.accent));
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(txt("Sao chép", 11.5, th.text))
                                                    .fill(th.panel_alt)
                                                    .stroke(Stroke::new(1.0_f32, th.border))
                                                    .rounding(Rounding::same(4.0)),
                                            )
                                            .clicked()
                                        {
                                            ctx.copy_text(self.license.machine_id.clone());
                                            self.push_log("[OK] Đã sao chép mã máy.".into());
                                        }
                                    });
                                });

                                ui.add_space(6.0);
                                ui.separator();
                                ui.add_space(4.0);

                                // Khu vực USB Key (cắm máy nào chạy máy đó)
                                ui.horizontal(|ui| {
                                    ui.label(txt_b("USB Key di động", 12.0, th.text));
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(txt("↻ Quét USB", 11.5, th.info))
                                                    .fill(th.panel_alt)
                                                    .stroke(Stroke::new(1.0_f32, th.border))
                                                    .rounding(Rounding::same(4.0)),
                                            )
                                            .clicked()
                                        {
                                            self.usb_drives = license::list_usb_drives();
                                            self.usb_scanned = true;
                                            self.license = license::load_state();
                                            if self.license.active_via_usb.is_some() {
                                                close = true;
                                                self.push_log("[OK] Đã nhận USB Key hợp lệ — kích hoạt bản đầy đủ.".into());
                                            }
                                        }
                                    });
                                });
                                if self.usb_scanned {
                                    if self.usb_drives.is_empty() {
                                        ui.label(txt("Không thấy ổ USB nào đang cắm.", 11.5, th.muted));
                                    } else {
                                        for u in self.usb_drives.clone() {
                                            ui.horizontal(|ui| {
                                                if let Some(uid) = u.usb_id {
                                                    ui.label(txt(format!("{} ", u.drive), 11.5, th.muted));
                                                    ui.label(txt_b(uid.clone(), 11.5, th.info))
                                                        .on_hover_text(u.model);
                                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                        if ui
                                                            .add(
                                                                egui::Button::new(txt("Sao chép", 11.0, th.text))
                                                                    .fill(th.panel_alt)
                                                                    .stroke(Stroke::new(1.0_f32, th.border))
                                                                    .rounding(Rounding::same(4.0)),
                                                            )
                                                            .clicked()
                                                        {
                                                            ctx.copy_text(uid.clone());
                                                            self.push_log(format!("[OK] Đã sao chép mã USB ({}): {uid}", u.drive));
                                                        }
                                                    });
                                                } else {
                                                    ui.label(txt(
                                                        format!("{} ({}): không có mã phần cứng chuẩn — dùng USB chính hãng (SanDisk/Kingston).", u.drive, u.model),
                                                        11.0,
                                                        th.warning,
                                                    ));
                                                }
                                            });
                                        }
                                    }
                                }

                                ui.add_space(6.0);
                                ui.separator();
                                ui.add_space(6.0);

                                if self.license.full {
                                    if let Some(usb_info) = &self.license.active_via_usb {
                                        ui.label(txt_b(format!("✓ Đã kích hoạt qua USB Key: {usb_info}"), 12.5, th.success));
                                    } else {
                                        ui.label(txt_b("✓ Đã kích hoạt bản đầy đủ.", 12.5, th.success));
                                    }
                                    if let Some(days) = self.license.days_remaining() {
                                        ui.label(txt(format!("Thời hạn sử dụng: còn {days} ngày (tự gia hạn offline 30 ngày khi có mạng)."), 11.5, th.muted));
                                    } else {
                                        ui.label(txt("Thời hạn sử dụng: Vĩnh viễn.", 11.5, th.muted));
                                    }
                                    if let Some(sk) = &self.license.short_key {
                                        ui.horizontal(|ui| {
                                            ui.label(txt("Mã bản quyền:", 11.5, th.muted));
                                            ui.label(txt_b(sk.clone(), 11.5, th.info));
                                        });
                                    }
                                } else {
                                    ui.label(txt("Nhập mã bản quyền (vd: MCGS-XXXX-XXXX-XXXX) hoặc chọn file .key:", 11.5, th.muted));
                                    ui.add_space(4.0);
                                    ui.add(
                                        egui::TextEdit::multiline(&mut self.key_input)
                                            .hint_text("MCGS-XXXX-XXXX-XXXX")
                                            .desired_rows(2)
                                            .desired_width(304.0),
                                    );
                                    ui.add_space(6.0);
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        let half_w = 149.0;
                                        let btn = egui::Button::new(txt_b("Kích hoạt", 12.5, th.accent_text))
                                            .fill(th.accent)
                                            .stroke(Stroke::NONE)
                                            .rounding(Rounding::same(4.0))
                                            .min_size(Vec2::new(half_w, 32.0));
                                        if ui.add(btn).clicked() {
                                            match license::activate(&self.key_input) {
                                                Ok(st) => {
                                                    let via_usb = st.active_via_usb.clone();
                                                    self.license = st;
                                                    self.key_input.clear();
                                                    close = true;
                                                    if let Some(u) = via_usb {
                                                        self.push_log(format!("[OK] Kích hoạt USB Key thành công ({u}) — đã tự lưu mcgs-license.key lên USB."));
                                                    } else {
                                                        self.push_log("[OK] Kích hoạt thành công.".into());
                                                    }
                                                }
                                                Err(e) => self.push_log(format!(
                                                    "[XX] Kích hoạt thất bại: {e}"
                                                )),
                                            }
                                        }
                                        let file_btn = egui::Button::new(txt_b("Chọn file .key…", 12.0, th.text))
                                            .fill(th.panel_alt)
                                            .stroke(Stroke::new(1.0_f32, th.border_strong))
                                            .rounding(Rounding::same(4.0))
                                            .min_size(Vec2::new(half_w, 32.0));
                                        if ui.add(file_btn).clicked() {
                                            if let Some(p) = rfd::FileDialog::new()
                                                .add_filter("MCGS License Key (*.key)", &["key", "txt"])
                                                .pick_file()
                                            {
                                                match license::activate_from_file(&p) {
                                                    Ok(st) => {
                                                        let via_usb = st.active_via_usb.clone();
                                                        self.license = st;
                                                        self.key_input.clear();
                                                        close = true;
                                                        if let Some(u) = via_usb {
                                                            self.push_log(format!("[OK] Đã kích hoạt USB Key từ file ({u})."));
                                                        } else {
                                                            self.push_log("[OK] Đã kích hoạt bản đầy đủ từ file .key.".into());
                                                        }
                                                    }
                                                    Err(e) => self.push_log(format!(
                                                        "[XX] Kích hoạt từ file thất bại: {e}"
                                                    )),
                                                }
                                            }
                                        }
                                    });
                                }
                            }
                            Menu::Help => {
                                if self.menu_item(ui, th, "Kiểm tra cập nhật", "", !self.running) {
                                    close = true;
                                    self.spawn_update();
                                }
                                if self.menu_item(ui, th, "Hướng dẫn sử dụng", "", true) {
                                    close = true;
                                    self.open_guide();
                                }
                                if self.menu_item(ui, th, "Về tool này", "", true) {
                                    close = true;
                                    self.modal = Modal::About;
                                }
                            }
                            Menu::None => {}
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
            .rounding(Rounding::same(6.0))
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
                        .rounding(Rounding::same(4.0))
                        .inner_margin(Margin::symmetric(12.0, 12.0))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(txt(
                                "Hàng đợi trống — bấm \"Chọn thư mục\" (Ctrl+O) hoặc \"Chọn file .MCP\" (Ctrl+Shift+O).",
                                12.5,
                                th.muted,
                            ));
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
                                .rounding(Rounding::same(4.0))
                                .inner_margin(Margin { left: 10.0, right: 8.0, top: 6.0, bottom: 6.0 })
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
                                                    .rounding(Rounding::same(4.0))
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
            .rounding(Rounding::same(6.0))
            .inner_margin(Margin::same(10.0))
            .show(ui, |ui| {
                ui.set_min_height((height - 20.0).max(120.0));
                ui.set_min_width(ui.available_width());

                // Header của khung Tiến độ & Kết quả
                ui.horizontal(|ui| {
                    ui.label(txt_b("Tiến độ & Kết quả", 13.0, th.text));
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
                        (th.danger, "Hoàn tất (có thư mục thất bại)".to_string())
                    } else {
                        (th.success, "Hoàn tất — đã sẵn sàng mở kết quả".to_string())
                    }
                } else {
                    (th.muted, "Chưa chạy — chọn thư mục backup rồi bấm CHẠY".to_string())
                };

                egui::Frame::none()
                    .fill(th.panel_alt)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .rounding(Rounding::same(5.0))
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
                        let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 10.0), egui::Sense::hover());
                        let p = ui.painter();
                        p.rect_filled(bar_rect, Rounding::same(5.0), th.progress_track);
                        if self.progress_anim > 0.0 {
                            let fill_w = (bar_rect.width() * self.progress_anim.clamp(0.0, 1.0)).max(6.0);
                            let fill_rect = Rect::from_min_size(bar_rect.min, Vec2::new(fill_w, bar_rect.height()));
                            p.rect_filled(fill_rect, Rounding::same(5.0), bar_color);
                        }
                    });

                ui.add_space(8.0);

                // Vùng hiển thị thẻ KẾT QUẢ (không in từng dòng log chi tiết)
                egui::Frame::none()
                    .fill(th.log_bg)
                    .stroke(Stroke::new(1.0_f32, th.border))
                    .rounding(Rounding::same(5.0))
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
                                            .rounding(Rounding::same(5.0))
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
                                                        .rounding(Rounding::same(4.0))
                                                        .min_size(Vec2::new(0.0, 28.0));
                                                    if ui.add(dir_btn).clicked() {
                                                        open_dir = Some(r.out_dir.clone());
                                                    }
                                                    if let Some(f) = &r.out_file {
                                                        let mcp_btn = egui::Button::new(txt_b("Mở file .MCP", 12.0, th.accent_text))
                                                            .fill(th.accent)
                                                            .stroke(Stroke::NONE)
                                                            .rounding(Rounding::same(4.0))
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
                                            "Đang chạy tiến trình khôi phục… Kết quả sẽ hiện tại đây khi đạt 100%."
                                        } else {
                                            "Chưa có kết quả. Khi chạy xong 100%, thẻ kết quả và 2 nút mở nhanh sẽ hiển thị ở đây."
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
            Modal::Locale => "Chưa đúng locale",
            Modal::About => "Về tool này",
            Modal::None => "",
        };
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .frame(
                egui::Frame::none()
                    .fill(th.panel)
                    .stroke(Stroke::new(1.0_f32, th.border_strong))
                    .rounding(Rounding::same(8.0))
                    .shadow(egui::epaint::Shadow {
                        offset: Vec2::new(0.0, 8.0),
                        blur: 18.0,
                        spread: 0.0,
                        color: Color32::from_black_alpha(if th.dark { 140 } else { 60 }),
                    })
                    .inner_margin(Margin::same(18.0)),
            )
            .show(ctx, |ui| {
                ui.set_max_width(410.0);
                match self.modal {
                    Modal::Locale => {
                        ui.label(txt(
                            format!(
                                "Máy này đang để locale {}. McgsPro cần Chinese (Simplified) thì bảng Recipe và báo lỗi mới hiện đúng.",
                                self.locale_name
                            ),
                            13.5,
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
                            let change = egui::Button::new(txt_b("Đổi giúp tôi", 13.5, th.accent_text))
                                .fill(th.accent)
                                .stroke(Stroke::NONE)
                                .rounding(Rounding::same(4.0))
                                .min_size(Vec2::new(w, 36.0));
                            if ui.add(change).clicked() {
                                self.close_locale_modal(true);
                                self.modal = Modal::None;
                                match locale::change_to_zh_cn_and_restart() {
                                    Ok(()) => self.push_log(
                                        "[!!] Đang đổi locale sang zh-CN (cần bấm Yes ở hộp quyền quản trị). Máy sẽ khởi động lại sau 30 giây, hủy bằng lệnh shutdown /a.".into(),
                                    ),
                                    Err(e) => self.push_log(format!(
                                        "[XX] Không đổi được locale: {e}"
                                    )),
                                }
                            }
                            let later = egui::Button::new(txt("Để sau", 13.5, th.text))
                                .fill(th.panel_alt)
                                .stroke(Stroke::new(1.0_f32, th.border))
                                .rounding(Rounding::same(4.0))
                                .min_size(Vec2::new(w, 36.0));
                            if ui.add(later).clicked() {
                                self.close_locale_modal(false);
                                self.modal = Modal::None;
                            }
                        });
                    }
                    Modal::About => {
                        ui.label(txt_b("MCGS Recovery Tool", 15.5, th.text));
                        ui.label(txt(
                            format!("Phiên bản {}", env!("CARGO_PKG_VERSION")),
                            13.0,
                            th.muted,
                        ));
                        ui.add_space(8.0);
                        ui.label(txt(
                            "Khôi phục project McgsPro .MCP từ backup HMI: backup đầy đủ lấy file gốc, backup không upload dịch ngược từ runtime.",
                            13.0,
                            th.text,
                        ));
                        ui.add_space(16.0);
                        let btn = egui::Button::new(txt_b("Đóng", 13.5, th.accent_text))
                            .fill(th.accent)
                            .stroke(Stroke::NONE)
                            .rounding(Rounding::same(4.0))
                            .min_size(Vec2::new(ui.available_width(), 34.0));
                        if ui.add(btn).clicked() {
                            self.modal = Modal::None;
                        }
                    }
                    Modal::None => {}
                }
            });
    }
}

/// Khung nhóm kiểu WinForms GroupBox.
fn group_box(ui: &mut egui::Ui, th: &Theme, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(th.panel)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(6.0))
        .inner_margin(Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(txt_b(title, 12.0, th.muted));
            ui.add_space(6.0);
            body(ui);
        });
}

/// Thẻ badge nhỏ dạng pill.
fn pill_badge(ui: &mut egui::Ui, label: &str, text_color: Color32, fill: Color32, border: Color32) {
    egui::Frame::none()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::symmetric(7.0, 2.0))
        .show(ui, |ui| {
            ui.label(txt_b(label, 11.0, text_color));
        });
}

/// Ô thống kê nhỏ trong sidebar.
fn stat_tile(ui: &mut egui::Ui, th: &Theme, width: f32, label: &str, count: usize, color: Color32) {
    egui::Frame::none()
        .fill(th.panel_alt)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(4.0))
        .inner_margin(Margin::symmetric(8.0, 5.0))
        .show(ui, |ui| {
            ui.set_min_width((width - 18.0).max(40.0));
            ui.vertical(|ui| {
                ui.label(txt(label, 10.5, th.muted));
                ui.label(txt_b(count.to_string(), 14.5, color));
            });
        });
}

/// Nút chuyển chế độ Sáng / Tối với icon vẽ vector sắc nét.
fn theme_toggle_button(ui: &mut egui::Ui, th: &Theme) -> egui::Response {
    let label = if th.dark { "Sáng" } else { "Tối" };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(66.0, 22.0), egui::Sense::click());
    let p = ui.painter();
    let fill = if resp.hovered() { th.hover_bg } else { th.panel_alt };
    p.rect_filled(rect, Rounding::same(11.0), fill);
    p.rect_stroke(rect, Rounding::same(11.0), Stroke::new(1.0_f32, th.border));
    let ic = Pos2::new(rect.min.x + 14.0, rect.center().y);
    if th.dark {
        // Icon mặt trời (chuyển sang Sáng)
        p.circle_filled(ic, 4.0, th.accent);
        for deg in [0.0_f32, 45.0, 90.0, 135.0, 180.0, 225.0, 270.0, 315.0] {
            let rad = deg.to_radians();
            let a = Pos2::new(ic.x + rad.cos() * 5.8, ic.y + rad.sin() * 5.8);
            let b = Pos2::new(ic.x + rad.cos() * 7.5, ic.y + rad.sin() * 7.5);
            p.line_segment([a, b], Stroke::new(1.2_f32, th.accent));
        }
    } else {
        // Icon mặt trăng khuyết (chuyển sang Tối)
        p.circle_filled(ic, 5.2, th.info);
        p.circle_filled(Pos2::new(ic.x + 2.4, ic.y - 1.6), 4.4, fill);
    }
    p.text(
        Pos2::new(rect.min.x + 26.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::new(11.5, FontFamily::Name("bold".into())),
        th.text,
    );
    resp.on_hover_text(if th.dark {
        "Chuyển sang giao diện Sáng"
    } else {
        "Chuyển sang giao diện Tối"
    })
}

/// Nút nhỏ trong header khung Tiến độ & Kết quả.
fn mini_header_button(ui: &mut egui::Ui, th: &Theme, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(txt(label, 11.5, if enabled { th.text } else { th.muted }))
        .fill(th.panel_alt)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(4.0))
        .min_size(Vec2::new(0.0, 24.0));
    ui.add_enabled(enabled, btn)
}

/// Nút nhỏ 2 cột trong thẻ Thư mục xuất.
fn compact_button(ui: &mut egui::Ui, th: &Theme, width: f32, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(txt(label, 11.5, if enabled { th.text } else { th.muted }))
        .fill(th.panel_alt)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(4.0))
        .min_size(Vec2::new(width, 28.0));
    ui.add_enabled(enabled, btn)
}

/// Nút cột trái (Làm mới / Clear).
fn side_button(ui: &mut egui::Ui, th: &Theme, width: f32, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(txt(label, 12.0, if enabled { th.text } else { th.muted }))
        .fill(th.panel_alt)
        .stroke(Stroke::new(1.0_f32, th.border))
        .rounding(Rounding::same(4.0))
        .min_size(Vec2::new(width, 32.0));
    ui.add_enabled(enabled, btn)
}

/// Nút Chọn thư mục với icon thư mục vàng vẽ tay (hình học).
fn folder_button(ui: &mut egui::Ui, th: &Theme, width: f32, enabled: bool) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, 40.0), egui::Sense::click());
    let p = ui.painter();
    let fill = if resp.hovered() && enabled {
        th.hover_bg
    } else {
        th.panel_alt
    };
    p.rect_filled(rect, Rounding::same(4.0), fill);
    p.rect_stroke(rect, Rounding::same(4.0), Stroke::new(1.0_f32, th.border_strong));
    let label_w = 118.0;
    let icon_x = rect.center().x - label_w / 2.0;
    let cy = rect.center().y;
    let body = Rect::from_min_size(Pos2::new(icon_x, cy - 6.0), Vec2::new(19.0, 13.0));
    p.rect_filled(body, Rounding::same(2.0), Color32::from_rgb(0xe8, 0xa3, 0x3d));
    let tab = Rect::from_min_size(Pos2::new(icon_x, cy - 9.0), Vec2::new(8.5, 4.0));
    p.rect_filled(tab, Rounding::same(1.5), Color32::from_rgb(0xe8, 0xa3, 0x3d));
    let front = Rect::from_min_size(Pos2::new(icon_x, cy - 3.0), Vec2::new(19.0, 10.0));
    p.rect_filled(front, Rounding::same(2.0), Color32::from_rgb(0xff, 0xcf, 0x6b));
    p.text(
        Pos2::new(icon_x + 26.0, cy),
        egui::Align2::LEFT_CENTER,
        "Chọn thư mục",
        FontId::new(13.5, FontFamily::Name("bold".into())),
        if enabled { th.text } else { th.muted },
    );
    resp
}

/// Nút Chọn file .MCP lẻ (gỡ mật khẩu trực tiếp) với icon tài liệu vẽ tay.
fn file_mcp_button(ui: &mut egui::Ui, th: &Theme, width: f32, enabled: bool) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, 36.0), egui::Sense::click());
    let p = ui.painter();
    let fill = if resp.hovered() && enabled {
        th.hover_bg
    } else {
        th.panel_alt
    };
    p.rect_filled(rect, Rounding::same(4.0), fill);
    p.rect_stroke(rect, Rounding::same(4.0), Stroke::new(1.0_f32, th.border_strong));
    let label_w = 122.0;
    let icon_x = rect.center().x - label_w / 2.0;
    let cy = rect.center().y;
    let doc = Rect::from_min_size(Pos2::new(icon_x + 2.0, cy - 8.0), Vec2::new(14.0, 16.0));
    p.rect_filled(doc, Rounding::same(2.0), th.info);
    p.line_segment(
        [Pos2::new(icon_x + 5.0, cy - 2.0), Pos2::new(icon_x + 13.0, cy - 2.0)],
        Stroke::new(1.4_f32, Color32::WHITE),
    );
    p.line_segment(
        [Pos2::new(icon_x + 5.0, cy + 2.5), Pos2::new(icon_x + 11.0, cy + 2.5)],
        Stroke::new(1.4_f32, Color32::WHITE),
    );
    p.text(
        Pos2::new(icon_x + 24.0, cy),
        egui::Align2::LEFT_CENTER,
        "Chọn file .MCP",
        FontId::new(13.0, FontFamily::Name("bold".into())),
        if enabled { th.text } else { th.muted },
    );
    resp
}

/// Nút CHẠY chính với icon tam giác play vẽ tay.
fn run_button(ui: &mut egui::Ui, th: &Theme, width: f32, enabled: bool) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, 42.0), egui::Sense::click());
    let p = ui.painter();
    let fill = if !enabled {
        th.accent_disabled
    } else if resp.hovered() {
        th.accent_hover
    } else {
        th.accent
    };
    p.rect_filled(rect, Rounding::same(4.0), fill);
    let cy = rect.center().y;
    let cx = rect.center().x - 32.0;
    p.add(egui::Shape::convex_polygon(
        vec![
            Pos2::new(cx, cy - 6.5),
            Pos2::new(cx + 11.0, cy),
            Pos2::new(cx, cy + 6.5),
        ],
        th.accent_text,
        Stroke::NONE,
    ));
    p.text(
        Pos2::new(cx + 18.0, cy),
        egui::Align2::LEFT_CENTER,
        "CHẠY",
        FontId::new(14.5, FontFamily::Name("bold".into())),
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
