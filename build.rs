//! Build script:
//! 1. Mã hóa lõi (Python core, typeinfo, assembler .java/.class, jars)
//!    thành core.pack (ChaCha20 + HMAC) để nhúng vào exe — khách mở
//!    exe bằng hex editor không đọc được source lõi.
//! 2. Nhúng runtime portable (Python embeddable + Temurin JRE) từ
//!    runtime/runtime.zip do BUILD-EXE.ps1 tạo. Không có file đó
//!    (build dev/Linux) thì nhúng rỗng, app fallback Python/JDK hệ thống.
//!    McgsJetAssembler.class KHÔNG nằm trong runtime.zip nữa: nó được
//!    mã hóa vào core.pack (runtime/classes/McgsJetAssembler.class do
//!    BUILD-EXE.ps1 biên dịch) và giải mã vào thư mục lõi tạm lúc chạy.

#[path = "src/pack_crypto.rs"]
mod pack_crypto;

use std::path::PathBuf;

/// Lõi đóng kèm: (đường dẫn tương đối trong gói, đường dẫn nguồn).
const CORE_SOURCES: &[(&str, &str)] = &[
    ("mcgs_core.py", "core/mcgs_core.py"),
    ("rebuild.py", "core/rebuild.py"),
    ("mcgs-datacentre-to-objdata.py", "core/mcgs-datacentre-to-objdata.py"),
    ("mcgs-device-convert.py", "core/mcgs-device-convert.py"),
    ("mcgs-language-security-convert.py", "core/mcgs-language-security-convert.py"),
    ("mcgs-strategy-convert.py", "core/mcgs-strategy-convert.py"),
    ("mcgs-window-convert.py", "core/mcgs-window-convert.py"),
    ("mcgs-parts/mcgs_script.py", "core/mcgs-parts/mcgs_script.py"),
    ("mcgs-parts/part_5008.py", "core/mcgs-parts/part_5008.py"),
    ("mcgs-parts/part_5025_502a.py", "core/mcgs-parts/part_5025_502a.py"),
    ("mcgs-parts/part_button.py", "core/mcgs-parts/part_button.py"),
    ("mcgs-parts/part_plugin_misc.py", "core/mcgs-parts/part_plugin_misc.py"),
    ("mcgs-parts/part_shape_group.py", "core/mcgs-parts/part_shape_group.py"),
    ("seed-with-linguist.json", "core/seed-with-linguist.json"),
    ("linguist_336.bin", "core/linguist_336.bin"),
    // TYPEINFO template 3.3.6: thiếu row này bảng Recipe/báo lỗi
    // (plugin 0x503d) không hiện trong McgsPro dù đã cài ActiveX.
    ("typeinfo_336.bin", "core/typeinfo_336.bin"),
    ("McgsJetAssembler.java", "core/McgsJetAssembler.java"),
    ("jars/jackcess-4.0.12.jar", "core/jars/jackcess-4.0.12.jar"),
    ("jars/commons-lang3-3.18.0.jar", "core/jars/commons-lang3-3.18.0.jar"),
    ("jars/commons-logging-1.2.jar", "core/jars/commons-logging-1.2.jar"),
    ("jars/gson-2.11.0.jar", "core/jars/gson-2.11.0.jar"),
];

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/pack_crypto.rs");

    // --- core.pack (mã hóa) ---
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for (rel, src) in CORE_SOURCES {
        let path = manifest.join(src);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("không đọc được lõi {}: {e}", path.display()));
        files.push((rel.to_string(), bytes));
    }
    // Assembler đã biên dịch (chỉ có khi BUILD-EXE.ps1 đã chạy).
    let class_path = manifest
        .join("runtime")
        .join("classes")
        .join("McgsJetAssembler.class");
    println!("cargo:rerun-if-changed={}", class_path.display());
    if class_path.exists() {
        let bytes = std::fs::read(&class_path).expect("đọc McgsJetAssembler.class");
        files.push(("classes/McgsJetAssembler.class".to_string(), bytes));
    }
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
    let pack = pack_crypto::pack_files(&refs);
    std::fs::write(out_dir.join("core.pack"), pack).expect("ghi core.pack");

    // --- runtime.zip (Python + JRE, không mã hóa: runtime công khai) ---
    let src = manifest.join("runtime").join("runtime.zip");
    let out = out_dir.join("runtime.zip");
    println!("cargo:rerun-if-changed={}", src.display());
    if src.exists() {
        std::fs::copy(&src, &out).expect("copy runtime.zip");
    } else {
        std::fs::write(&out, b"").expect("write empty runtime.zip");
    }
}
