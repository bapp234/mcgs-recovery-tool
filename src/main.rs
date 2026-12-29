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
    let base = input.file_name().map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.trim().is_empty()).unwrap_or_else(|| "backup".into());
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

const BG: Color32 = Color32::from_rgb(0x1e, 0x21, 0x26);
const BAR: Color32 = Color32::from_rgb(0x15, 0x18, 0x1c);
const PANEL: Color32 = Color32::from_rgb(0x2c, 0x30, 0x38);
const BORDER: Color32 = Color32::from_rgb(0x3a, 0x3f, 0x47);
const TEXT: Color32 = Color32::from_rgb(0xe8, 0xea, 0xed);
const MUTED: Color32 = Color32::from_rgb(0x9a, 0xa3, 0xad);
const AMBER: Color32 = Color32::from_rgb(0xf5, 0xa6, 0x23);
const GREEN: Color32 = Color32::from_rgb(0x8f, 0xd1, 0x8f);
const RED: Color32 = Color32::from_rgb(0xff, 0x8a, 0x80);
const LOG_BG: Color32 = Color32::from_rgb(0x0f, 0x11, 0x14);
const YELLOW: Color32 = Color32::from_rgb(0xf5, 0xc5, 0x42);
const PATH_BLUE: Color32 = Color32::from_rgb(0x79, 0xc0, 0xff);
const SELECT_BG: Color32 = Color32::from_rgb(0x5a, 0x43, 0x0d);

fn txt(s: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(s).font(FontId::new(size, FontFamily::Proportional)).color(color)
}
fn txt_b(s: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(s).font(FontId::new(size, FontFamily::Name("bold".into()))).color(color)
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
    status: ItemStatus,
    out_dir: Option<PathBuf>,
    out_file: Option<PathBuf>,
}

impl QueueItem {
    fn new(path: String) -> Self { Self { path, status: ItemStatus::Waiting, out_dir: None, out_file: None } }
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
            if !Path::new(&item.path).is_dir() { missing += 1; }
        }
        let total = self.folders.len();
        if missing == 0 {
            self.push_log(format!("[OK] Làm mới: {total} thư mục trong hàng đợi, tất cả còn tồn tại, trạng thái về chờ chạy."));
        } else {
            self.push_log(format!("[!!] Làm mới: {total} thư mục trong hàng đợi, {missing} thư mục không còn tồn tại."));
        }
    }

    fn clear_all(&mut self) {
        if self.running { return; }
        self.folders.clear();
        self.log.clear();
        self.log_selected_all = false;
        self.push_log("[OK] Đã xóa hàng đợi và log.".into());
    }

    fn choose_folders(&mut self) {
        if self.running {
            return;
        }
        // Chọn nhiều thư mục cùng lúc (Ctrl/Shift trong hộp thoại),
        // CHẠY xử lý lần lượt theo hàng đợi thứ tự đã chọn.
        if let Some(dirs) = rfd::FileDialog::new().pick_folders() {
            let mut added = 0usize;
            for d in dirs {
                let path = d.to_string_lossy().into_owned();
                if !self.folders.iter().any(|f| f.path == path) {
                    self.folders.push(QueueItem::new(path.clone()));
                    added += 1;
                    self.push_log(format!("[OK] Đã chọn: {path}"));
                }
            }
            if added > 0 {
                self.push_log(format!(
                    "[OK] Hàng đợi: {} thư mục, bấm CHẠY để xử lý lần lượt.",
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
            self.push_log("[!!] Chưa chọn thư mục backup.".into());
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
        for item in &mut self.folders {
            item.status = ItemStatus::Waiting;
            item.out_dir = None;
            item.out_file = None;
        }
        let paths: Vec<String> = self.folders.iter().map(|f| f.path.clone()).collect();
        let out_root = PathBuf::from(&self.output_dir);
        let (tx, rx) = channel::<GuiMsg>();
        let (dtx, drx) = channel::<i32>();
        self.rx = Some(rx);
        self.done_rx = Some(drx);
        self.running = true;
        std::thread::spawn(move || {
            // Hàng đợi: xử lý lần lượt từng thư mục, một thư mục lỗi
            // không dừng cả hàng đợi. Demo đếm từng lượt thành công
            // (recover_one tự chặn khi hết lượt).
            let total = paths.len();
            let line = |tx: &Sender<GuiMsg>, l: String| { let _ = tx.send(GuiMsg::Line(l)); };
            line(&tx, format!("[OK] Hàng đợi {total} thư mục, chạy lần lượt."));
            let mut reserved = Vec::new();
            let mut code = 0;
            let mut ok_count = 0usize;
            let mut fail_count = 0usize;
            for (idx, path) in paths.iter().enumerate() {
                let _ = tx.send(GuiMsg::ItemStart(idx));
                line(&tx, format!("[OK] [{}/{}] {}", idx + 1, total, path));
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
                            if v["mode"] != "full" {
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
                    line(&tx, format!("[XX] [{}/{}] Thất bại khi quét, chuyển thư mục tiếp theo.", idx + 1, total));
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
                    line(&tx, format!("[XX] [{}/{}] Thất bại (mã {c}), chuyển thư mục tiếp theo.", idx + 1, total));
                } else {
                    ok_count += 1;
                    line(&tx, format!("[OK] [{}/{}] Xong.", idx + 1, total));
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
        // Không kích hoạt phím tắt khi đang gõ key.
        let typing = ctx.memory(|m| m.focused().is_some());
        if kb.pressed(ctx, &kb.menu_file) {
            self.menu = if self.menu == Menu::File { Menu::None } else { Menu::File };
        } else if kb.pressed(ctx, &kb.menu_activate) {
            self.menu = if self.menu == Menu::Activate { Menu::None } else { Menu::Activate };
        } else if kb.pressed(ctx, &kb.menu_help) {
            self.menu = if self.menu == Menu::Help { Menu::None } else { Menu::Help };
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

        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG;
        visuals.window_fill = PANEL;
        visuals.override_text_color = Some(TEXT);
        visuals.widgets.inactive.bg_fill = PANEL;
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x36, 0x3b, 0x44);
        visuals.widgets.active.bg_fill = Color32::from_rgb(0x40, 0x46, 0x52);
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER);
        visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, AMBER);
        visuals.selection.bg_fill = AMBER;
        visuals.window_rounding = Rounding::ZERO;
        visuals.menu_rounding = Rounding::ZERO;
        for w in [
            &mut visuals.widgets.noninteractive,
            &mut visuals.widgets.inactive,
            &mut visuals.widgets.hovered,
            &mut visuals.widgets.active,
            &mut visuals.widgets.open,
        ] {
            w.rounding = Rounding::ZERO;
        }
        ctx.set_visuals(visuals);

        self.menu_bar(ctx);

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(Margin::same(12.0)))
            .show(ctx, |ui| {
                ui.horizontal_top(|ui| {
                    // Cột trái: nút thao tác + thư mục xuất + số hàng đợi.
                    ui.vertical(|ui| {
                        ui.set_width(168.0);
                        if folder_button(ui, 168.0, !self.running).clicked() {
                            self.choose_folders();
                        }
                        ui.add_space(6.0);
                        if run_button(ui, 168.0, !self.running).clicked() {
                            self.spawn_run();
                        }
                        ui.add_space(6.0);
                        if side_button(ui, 168.0, "↻  Làm mới", !self.running).clicked() {
                            self.refresh_queue();
                        }
                        ui.add_space(6.0);
                        if side_button(ui, 168.0, "✕  Clear", !self.running).clicked() {
                            self.clear_all();
                        }
                        ui.add_space(12.0);
                        ui.label(txt("Thư mục xuất:", 11.5, MUTED));
                        let out_label = if self.output_dir.is_empty() {
                            "chưa chọn".to_string()
                        } else {
                            shorten_path(&self.output_dir, 34)
                        };
                        ui.label(txt(out_label, 11.5, PATH_BLUE))
                            .on_hover_text(self.output_dir.clone());
                        ui.add_space(6.0);
                        ui.label(txt(
                            format!("Hàng đợi: {} thư mục", self.folders.len()),
                            11.5, MUTED,
                        ));
                    });
                    ui.add_space(4.0);
                    ui.separator();
                    // Bên phải: hàng đợi trên, log màu dưới.
                    ui.vertical(|ui| {
                        self.queue_view(ui);
                        ui.add_space(8.0);
                        self.log_view(ui);
                    });
                });
            });

        self.menu_dropdown(ctx);
        self.modal_view(ctx);
    }
}

impl App {
    fn menu_bar(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("menu_bar")
            .frame(
                egui::Frame::none()
                    .fill(BAR)
                    .inner_margin(Margin::symmetric(6.0, 3.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    for (menu, label) in [
                        (Menu::File, "Tệp(F)"),
                        (Menu::Activate, "Kích hoạt(K)"),
                        (Menu::Help, "Trợ giúp(H)"),
                    ] {
                        let selected = self.menu == menu;
                        let btn = egui::Button::new(txt(label, 13.0, TEXT))
                            .fill(if selected { PANEL } else { Color32::TRANSPARENT })
                            .stroke(Stroke::NONE)
                            .rounding(Rounding::ZERO);
                        if ui.add(btn).clicked() {
                            self.menu = if selected { Menu::None } else { menu };
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (dot, label) = if self.license.full {
                            (GREEN, "Đã kích hoạt")
                        } else {
                            (AMBER, "Chưa kích hoạt")
                        };
                        ui.label(txt(label, 12.5, dot));
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::splat(9.0), egui::Sense::hover());
                        ui.painter().circle_filled(rect.center(), 4.0, dot);
                    });
                });
            });
    }

    fn menu_item(
        &mut self,
        ui: &mut egui::Ui,
        label: &str,
        shortcut: &str,
        enabled: bool,
    ) -> bool {
        let width = ui.available_width();
        let (rect, resp) =
            ui.allocate_exact_size(Vec2::new(width, 26.0), egui::Sense::click());
        if resp.hovered() && enabled {
            ui.painter().rect_filled(rect, Rounding::ZERO, Color32::from_rgb(0x36, 0x3b, 0x44));
        }
        let color = if enabled { TEXT } else { MUTED };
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
                FontId::new(12.0, FontFamily::Proportional),
                MUTED,
            );
        }
        enabled && resp.clicked()
    }

    fn menu_dropdown(&mut self, ctx: &egui::Context) {
        if self.menu == Menu::None || self.modal != Modal::None {
            self.menu_rect = None;
            return;
        }
        let x = match self.menu {
            Menu::File => 6.0,
            Menu::Activate => 64.0,
            Menu::Help => 152.0,
            Menu::None => 0.0,
        };
        let kb = self.keys.clone();
        let mut close = false;
        let area = egui::Area::new(egui::Id::new("menu_dropdown"))
            .fixed_pos(Pos2::new(x, 30.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(PANEL)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .rounding(Rounding::ZERO)
                    .inner_margin(Margin::same(4.0))
                    .show(ui, |ui| {
                        ui.set_min_width(260.0);
                        match self.menu {
                            Menu::File => {
                                if self.menu_item(
                                    ui,
                                    "Chọn thư mục…",
                                    &keybindings::KeyBindings::label(&kb.choose_folder),
                                    !self.running,
                                ) {
                                    close = true;
                                    self.choose_folders();
                                }
                                let out_label = if self.output_dir.is_empty() {
                                    "Thư mục xuất…".to_string()
                                } else {
                                    format!("Thư mục xuất…  {}", self.output_dir)
                                };
                                if self.menu_item(ui, &out_label, "", true) {
                                    close = true;
                                    self.choose_output();
                                }
                                if self.menu_item(
                                    ui,
                                    "Mở thư mục kết quả",
                                    &keybindings::KeyBindings::label(&kb.open_output),
                                    true,
                                ) {
                                    close = true;
                                    self.open_output();
                                }
                                if self.menu_item(
                                    ui,
                                    "Sao chép log",
                                    &keybindings::KeyBindings::label(&kb.copy_log),
                                    true,
                                ) {
                                    close = true;
                                    self.copy_log(ctx);
                                }
                                if self.menu_item(
                                    ui,
                                    "Làm mới hàng đợi",
                                    &keybindings::KeyBindings::label(&kb.refresh),
                                    !self.running,
                                ) {
                                    close = true;
                                    self.refresh_queue();
                                }
                                if self.menu_item(
                                    ui,
                                    "Clear (xóa hàng đợi + log)",
                                    &keybindings::KeyBindings::label(&kb.clear_all),
                                    !self.running,
                                ) {
                                    close = true;
                                    self.clear_all();
                                }
                                if self.menu_item(
                                    ui,
                                    "Xóa log",
                                    &keybindings::KeyBindings::label(&kb.clear_log),
                                    true,
                                ) {
                                    close = true;
                                    self.log.clear();
                                    self.log_selected_all = false;
                                }
                                ui.separator();
                                if self.menu_item(ui, "Thoát", "", true) {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                            Menu::Activate => {
                                ui.horizontal(|ui| {
                                    ui.label(txt("Mã máy:", 12.5, MUTED));
                                    ui.label(txt_b(self.license.machine_id.clone(), 12.5, AMBER));
                                    if ui
                                        .add(
                                            egui::Button::new(txt("Sao chép", 12.0, TEXT))
                                                .rounding(Rounding::ZERO),
                                        )
                                        .clicked()
                                    {
                                        ctx.copy_text(self.license.machine_id.clone());
                                        self.push_log("[OK] Đã sao chép mã máy.".into());
                                    }
                                });
                                ui.add_space(6.0);
                                if self.license.full {
                                    ui.label(txt("Đã kích hoạt bản đầy đủ.", 13.0, GREEN));
                                } else {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.key_input)
                                            .hint_text("Dán key vào đây")
                                            .desired_width(252.0),
                                    );
                                    ui.add_space(6.0);
                                    let btn = egui::Button::new(txt_b("Kích hoạt", 13.0, BG))
                                        .fill(AMBER)
                                        .stroke(Stroke::NONE)
                                        .rounding(Rounding::ZERO)
                                        .min_size(Vec2::new(252.0, 30.0));
                                    if ui.add(btn).clicked() {
                                        match license::activate(&self.key_input) {
                                            Ok(st) => {
                                                self.license = st;
                                                self.key_input.clear();
                                                close = true;
                                                self.push_log(
                                                    "[OK] Kích hoạt thành công.".into(),
                                                );
                                            }
                                            Err(e) => self.push_log(format!(
                                                "[XX] Kích hoạt thất bại: {e}"
                                            )),
                                        }
                                    }
                                }
                            }
                            Menu::Help => {
                                if self.menu_item(ui, "Kiểm tra cập nhật", "", !self.running) {
                                    close = true;
                                    self.spawn_update();
                                }
                                if self.menu_item(ui, "Hướng dẫn sử dụng", "", true) {
                                    close = true;
                                    self.open_guide();
                                }
                                if self.menu_item(ui, "Về tool này", "", true) {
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
                    .map(|p| {
                        p.y > 30.0
                            && !area.response.rect.contains(p)
                    })
                    .unwrap_or(false)
        });
        if clicked_outside {
            self.menu = Menu::None;
        }
    }

    fn queue_view(&mut self, ui: &mut egui::Ui) {
        if self.folders.is_empty() {
            egui::Frame::none()
                .fill(PANEL)
                .stroke(Stroke::new(1.0_f32, BORDER))
                .rounding(Rounding::ZERO)
                .inner_margin(Margin::symmetric(10.0, 8.0))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(txt("Hàng đợi trống — bấm Chọn thư mục (chọn nhiều bằng Ctrl/Shift).", 12.5, MUTED));
                });
            return;
        }
        let rows = self.folders.len().min(4);
        egui::ScrollArea::vertical()
            .id_salt("queue_scroll")
            .max_height(rows as f32 * 34.0 + 8.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for item in &self.folders {
                    egui::Frame::none()
                        .fill(PANEL)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(Rounding::ZERO)
                        .inner_margin(Margin::symmetric(10.0, 6.0))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(txt_b(item.name(), 12.5, TEXT))
                                    .on_hover_text(item.path.clone());
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    match item.status {
                                        ItemStatus::Waiting => { ui.label(txt("chờ chạy", 12.0, MUTED)); }
                                        ItemStatus::Running => { ui.label(txt("đang chạy…", 12.0, AMBER)); }
                                        ItemStatus::Done => {
                                            if let Some(f) = &item.out_file {
                                                ui.label(txt(shorten_path(&f.to_string_lossy(), 52), 11.5, PATH_BLUE))
                                                    .on_hover_text(f.to_string_lossy().into_owned());
                                            }
                                            ui.label(txt("✓ xong", 12.0, GREEN));
                                        }
                                        ItemStatus::Failed => { ui.label(txt("✕ lỗi", 12.0, RED)); }
                                    }
                                });
                            });
                        });
                    ui.add_space(4.0);
                }
            });
    }

    fn log_view(&mut self, ui: &mut egui::Ui) {
        // Log màu từng dòng; bấm vào log rồi Ctrl+A chọn hết (nền
        // hổ phách đậm), Ctrl+C sao chép text thuần toàn bộ.
        // Khối KẾT QUẢ có nút mở thư mục / mở file .MCP.
        let height = ui.available_height();
        let mut open_dir: Option<PathBuf> = None;
        let mut open_mcp: Option<PathBuf> = None;
        let frame_resp = egui::Frame::none()
            .fill(LOG_BG)
            .stroke(Stroke::new(1.0_f32, if self.log_focused { AMBER } else { BORDER }))
            .rounding(Rounding::ZERO)
            .inner_margin(Margin::same(10.0))
            .show(ui, |ui| {
                ui.set_min_height((height - 20.0).max(80.0));
                ui.set_min_width(ui.available_width());
                egui::ScrollArea::vertical()
                    .id_salt("log_scroll")
                    .auto_shrink([false, false])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        for entry in &self.log {
                            match entry {
                                LogEntry::Line(line) => {
                                    let job = log_layout(line);
                                    let label = egui::Label::new(job).wrap().selectable(false);
                                    if self.log_selected_all {
                                        egui::Frame::none().fill(SELECT_BG).show(ui, |ui| {
                                            ui.set_min_width(ui.available_width());
                                            ui.add(label);
                                        });
                                    } else {
                                        ui.add(label);
                                    }
                                }
                                LogEntry::Result(r) => {
                                    let sep = "=".repeat(64);
                                    let mono = |t: String, c: Color32| {
                                        RichText::new(t).font(FontId::new(12.0, FontFamily::Monospace)).color(c)
                                    };
                                    ui.add(egui::Label::new(mono(sep.clone(), AMBER)).selectable(false));
                                    ui.add(egui::Label::new(mono(
                                        format!("KẾT QUẢ: {}", if r.success { "THÀNH CÔNG" } else { "THẤT BẠI" }),
                                        if r.success { GREEN } else { RED },
                                    )).selectable(false));
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        ui.add(egui::Label::new(mono("Thư mục xuất:".into(), TEXT)).selectable(false));
                                        ui.add(egui::Label::new(mono(r.out_dir.to_string_lossy().into_owned(), PATH_BLUE)).selectable(false));
                                    });
                                    match &r.out_file {
                                        Some(f) => {
                                            let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                                            let mut meta = Vec::new();
                                            if let Some(b) = r.size_bytes {
                                                meta.push(format!("{:.2} MB", b as f64 / 1_048_576.0).replace('.', ","));
                                            }
                                            if let Some(w) = r.windows { meta.push(format!("{w} cửa sổ")); }
                                            if let Some(c) = r.controls { meta.push(format!("{c} control")); }
                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing.x = 4.0;
                                                ui.add(egui::Label::new(mono("File xuất:".into(), TEXT)).selectable(false));
                                                ui.add(egui::Label::new(mono(name, PATH_BLUE)).selectable(false));
                                                if !meta.is_empty() {
                                                    ui.add(egui::Label::new(mono(format!("({})", meta.join(" · ")), MUTED)).selectable(false));
                                                }
                                            });
                                        }
                                        None => { ui.add(egui::Label::new(mono("File xuất: không có".into(), MUTED)).selectable(false)); }
                                    }
                                    ui.horizontal(|ui| {
                                        let btn = |ui: &mut egui::Ui, label: &str| {
                                            ui.add(egui::Button::new(txt(label, 12.0, AMBER))
                                                .fill(Color32::TRANSPARENT)
                                                .stroke(Stroke::new(1.0_f32, AMBER))
                                                .rounding(Rounding::ZERO)).clicked()
                                        };
                                        if btn(ui, "Mở thư mục kết quả") {
                                            open_dir = Some(r.out_dir.clone());
                                        }
                                        if let Some(f) = &r.out_file {
                                            if btn(ui, "Mở file .MCP") {
                                                open_mcp = Some(f.clone());
                                            }
                                        }
                                    });
                                    ui.add(egui::Label::new(mono(sep, AMBER)).selectable(false));
                                }
                            }
                        }
                        if self.running {
                            ui.label(txt("Đang chạy…", 12.0, MUTED));
                        }
                    });
            });
        // KHÔNG interact() phủ toàn khung log: widget đăng ký sau
        // nút Mở sẽ nuốt click của nút (lỗi v1.1.4 nút không bấm
        // được). Chỉ đọc vị trí click từ input, không đăng ký
        // widget, để nút trong khối KẾT QUẢ nhận click bình thường.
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
        if let Some(d) = open_dir { open_folder(&d); }
        if let Some(f) = open_mcp { open_file(&f); }
    }

    fn modal_view(&mut self, ctx: &egui::Context) {
        if self.modal == Modal::None {
            return;
        }
        // Lớp mờ phủ toàn cửa sổ.
        let screen = ctx.screen_rect();
        egui::Area::new(egui::Id::new("modal_dim"))
            .fixed_pos(screen.min)
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                let (rect, _) =
                    ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter()
                    .rect_filled(rect, Rounding::ZERO, Color32::from_black_alpha(140));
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
                    .fill(PANEL)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .rounding(Rounding::ZERO)
                    .inner_margin(Margin::same(16.0)),
            )
            .show(ctx, |ui| {
                ui.set_max_width(400.0);
                match self.modal {
                    Modal::Locale => {
                        ui.label(txt(
                            format!(
                                "Máy này đang để locale {}. McgsPro cần Chinese (Simplified) thì bảng Recipe và báo lỗi mới hiện đúng.",
                                self.locale_name
                            ),
                            13.5,
                            TEXT,
                        ));
                        ui.add_space(10.0);
                        ui.checkbox(
                            &mut self.locale_dont_ask,
                            txt("Không hỏi lại lần sau", 12.5, MUTED),
                        );
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            let w = (ui.available_width() - 8.0) / 2.0;
                            let change = egui::Button::new(txt_b("Đổi giúp tôi", 13.5, BG))
                                .fill(AMBER)
                                .stroke(Stroke::NONE)
                                .rounding(Rounding::ZERO)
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
                            let later = egui::Button::new(txt("Để sau", 13.5, TEXT))
                                .fill(PANEL)
                                .stroke(Stroke::new(1.0_f32, BORDER))
                                .rounding(Rounding::ZERO)
                                .min_size(Vec2::new(w, 36.0));
                            if ui.add(later).clicked() {
                                self.close_locale_modal(false);
                                self.modal = Modal::None;
                            }
                        });
                    }
                    Modal::About => {
                        ui.label(txt_b("MCGS Recovery Tool", 15.0, TEXT));
                        ui.label(txt(
                            format!("Phiên bản {}", env!("CARGO_PKG_VERSION")),
                            13.0,
                            MUTED,
                        ));
                        ui.add_space(6.0);
                        ui.label(txt(
                            "Khôi phục project McgsPro .MCP từ backup HMI: backup đầy đủ lấy file gốc, backup không upload dịch ngược từ runtime.",
                            13.0,
                            TEXT,
                        ));
                        ui.add_space(14.0);
                        let btn = egui::Button::new(txt_b("Đóng", 13.5, BG))
                            .fill(AMBER)
                            .stroke(Stroke::NONE)
                            .rounding(Rounding::ZERO)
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

/// Nút cột trái (Làm mới / Clear).
fn side_button(ui: &mut egui::Ui, width: f32, label: &str, enabled: bool) -> egui::Response {
    let btn = egui::Button::new(txt(label, 13.0, if enabled { TEXT } else { MUTED }))
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::ZERO)
        .min_size(Vec2::new(width, 36.0));
    ui.add_enabled(enabled, btn)
}

/// Nút Chọn thư mục với icon thư mục vàng vẽ tay (hình học).
fn folder_button(ui: &mut egui::Ui, width: f32, enabled: bool) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, 44.0), egui::Sense::click());
    let p = ui.painter();
    let fill = if resp.hovered() && enabled {
        Color32::from_rgb(0x36, 0x3b, 0x44)
    } else {
        PANEL
    };
    p.rect_filled(rect, Rounding::ZERO, fill);
    p.rect_stroke(rect, Rounding::ZERO, Stroke::new(1.0_f32, BORDER));
    // Icon thư mục: thân + tab, hai tông vàng.
    let label_w = 118.0;
    let icon_x = rect.center().x - label_w / 2.0;
    let cy = rect.center().y;
    let body = Rect::from_min_size(Pos2::new(icon_x, cy - 6.0), Vec2::new(20.0, 14.0));
    p.rect_filled(body, Rounding::ZERO, Color32::from_rgb(0xe8, 0xa3, 0x3d));
    let tab = Rect::from_min_size(Pos2::new(icon_x, cy - 9.0), Vec2::new(9.0, 4.0));
    p.rect_filled(tab, Rounding::ZERO, Color32::from_rgb(0xe8, 0xa3, 0x3d));
    let front = Rect::from_min_size(Pos2::new(icon_x, cy - 3.0), Vec2::new(20.0, 11.0));
    p.rect_filled(front, Rounding::ZERO, Color32::from_rgb(0xff, 0xcf, 0x6b));
    p.text(
        Pos2::new(icon_x + 27.0, cy),
        egui::Align2::LEFT_CENTER,
        "Chọn thư mục",
        FontId::new(14.0, FontFamily::Name("bold".into())),
        if enabled { TEXT } else { MUTED },
    );
    resp
}

/// Nút CHẠY hổ phách với icon tam giác play vẽ tay.
fn run_button(ui: &mut egui::Ui, width: f32, enabled: bool) -> egui::Response {
    let (rect, resp) =
        ui.allocate_exact_size(Vec2::new(width, 44.0), egui::Sense::click());
    let p = ui.painter();
    let fill = if !enabled {
        Color32::from_rgb(0x8a, 0x5f, 0x16)
    } else if resp.hovered() {
        Color32::from_rgb(0xff, 0xb5, 0x3d)
    } else {
        AMBER
    };
    p.rect_filled(rect, Rounding::ZERO, fill);
    let cy = rect.center().y;
    let cx = rect.center().x - 34.0;
    p.add(egui::Shape::convex_polygon(
        vec![
            Pos2::new(cx, cy - 7.0),
            Pos2::new(cx + 12.0, cy),
            Pos2::new(cx, cy + 7.0),
        ],
        BG,
        Stroke::NONE,
    ));
    p.text(
        Pos2::new(cx + 19.0, cy),
        egui::Align2::LEFT_CENTER,
        "CHẠY",
        FontId::new(15.0, FontFamily::Name("bold".into())),
        BG,
    );
    if enabled {
        resp
    } else {
        resp
    }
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
