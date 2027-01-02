#!/usr/bin/env python3
"""MCGS recovery core driver: scan + recover (full / partial).

Usage:
  python mcgs_core.py scan <input_dir>
  python mcgs_core.py recover [--replace-missing-plugins |
                               --no-replace-missing-plugins]
                              [--reset-project-password]
                              <input_dir> <out.mcp> <report.md>

--reset-project-password: chi dung khi duoc chu so huu uy quyen. Voi
backup day du, go ma hoa mat khau mo project cua McgsPro (header
cua so/thiet bi/chien luoc + ACCESSRIGHT + dau VERSION, xem
unlock_seed) va dung lai vao file Jet moi khong mat khau database;
user/mat khau runtime (SecurityUser) giu nguyen. Backup khong
upload von khong mang mat khau mo project.

--replace-missing-plugins: thay control plugin thiếu component
ActiveX (AlarmTableView/AlarmScrollBar/DrawRecipe) bằng ô ghi chú
label để compile được (GUI bật mặc định và luôn truyền cờ rõ ràng).

Input may be a HMI backup folder (contains context.dat/index.dat somewhere
below it, optionally #BKCompreProj.bin) or an already-extracted objects
folder (NN-NAME.bin files).  scan prints one JSON object; recover streams
log lines and writes the .MCP plus a Vietnamese markdown report.
"""
import contextlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

CORE = Path(__file__).resolve().parent
BK_NAME = "#BKCompreProj.bin"
# Windows: subprocess chạy ngầm, không bật terminal đen che GUI.
# (Tiến trình cha không có console nên con console sẽ tự mở cửa sổ
# mới nếu thiếu cờ này.) Log vẫn stream qua pipe vào Nhật ký.
NO_WINDOW = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

LOSSES = [
    "Group nesting bị phẳng (runtime không lưu parent/boundary/tên group); "
    "control giữ nguyên vị trí tuyệt đối, thứ tự và hành vi.",
    "Ảnh gốc độ phân giải cao đã bị resize lúc compile; bản khôi phục dùng "
    "ảnh runtime (hiển thị đúng như màn hình đang chạy).",
    "Comment/spacing script gốc mất; logic decompile từ bytecode giữ nguyên.",
    "Mật khẩu user để trống (runtime chỉ còn digest, chưa chứng minh editor "
    "lưu digest nguyên văn); đặt lại mật khẩu trong McgsPro sau khôi phục.",
    "Driver/component tùy chỉnh (ví dụ H5U/OPC UA) không nằm trong backup; "
    "cần gói driver Windows (.dll/.ui) từ máy lập trình để compile/nạp.",
]


def log(msg):
    print(msg, flush=True)


@contextlib.contextmanager
def ascii_temp_dir(prefix="mcgs-recovery-"):
    """Temp dir with an ASCII-only path on Windows.

    %TEMP% sits under the user profile; a username with diacritics makes
    javac/java mangle filename arguments (native codepage), so stage work
    under %SystemDrive%\\mcgs-recovery-work-* instead.  Falls back to the
    system temp dir when that is not writable / not Windows.
    """
    if os.name == "nt":
        drive = os.environ.get("SystemDrive", "C:")
        for base in (Path(drive + "\\"), Path("C:\\")):
            try:
                base.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(
                        prefix="mcgs-recovery-work-", dir=str(base)) as tmp:
                    if tmp.isascii():
                        yield Path(tmp)
                        return
            except OSError:
                continue
    with tempfile.TemporaryDirectory(prefix=prefix) as tmp:
        yield Path(tmp)


def expand_mcgszipe(segment):
    if len(segment) < 16 or segment[:8] != b"MCGSZIPE":
        raise ValueError("không phải segment MCGSZIPE")
    declared = struct.unpack_from("<I", segment, 8)[0]
    data = zlib.decompress(segment[16:])
    if len(data) != declared:
        log(f"Cảnh báo: kích thước giải nén {len(data)} khác header {declared}")
    return data


def find_bk(root):
    hits = sorted(root.rglob(BK_NAME))
    return hits[0] if hits else None


def find_pair(root):
    pairs = []
    for index in root.rglob("index.dat"):
        context = index.parent / "context.dat"
        if context.exists():
            pairs.append((context.stat().st_size, index.parent))
    if not pairs:
        return None
    pairs.sort(reverse=True)
    return pairs[0][1]


def parse_index(pair_dir):
    index = (pair_dir / "index.dat").read_bytes()
    context = (pair_dir / "context.dat").read_bytes()
    if len(index) < 4:
        raise ValueError("index.dat quá ngắn")
    count = struct.unpack_from("<I", index, 0)[0]
    pos, entries = 4, []
    for i in range(count):
        type_code, name_len = struct.unpack_from("<II", index, pos)
        pos += 8
        name = index[pos:pos + name_len].decode("utf-8")
        pos += name_len
        offset, size = struct.unpack_from("<II", index, pos)
        pos += 8
        if offset + size > len(context):
            raise ValueError(f"object {name} vượt bounds context.dat")
        entries.append({"index": i, "type": type_code, "name": name,
                        "offset": offset, "size": size})
    return entries, context


def safe_name(name):
    return re.sub(r'[\\/:*?"<>|]', "_", name).strip() or "object"


def extract_objects(pair_dir, out_dir):
    entries, context = parse_index(pair_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for e in entries:
        segment = context[e["offset"]:e["offset"] + e["size"]]
        data = expand_mcgszipe(segment) if segment[:8] == b"MCGSZIPE" else segment
        base = f"{e['index']:02d}-{safe_name(e['name'])}"
        (out_dir / f"{base}.raw.bin").write_bytes(segment)
        (out_dir / f"{base}.bin").write_bytes(data)
    lan_ini = Path(pair_dir) / "lan_setup.ini"
    if lan_ini.is_file():
        shutil.copy2(lan_ini, out_dir / "lan_setup.ini")
    return entries


def objects_dir_of(root):
    """Return (kind, path): 'objects' if root already holds NN-*.bin."""
    bins = [p for p in root.glob("*.bin") if ".raw." not in p.name]
    if any("MCGS_DATACENTRE" in p.name for p in bins):
        return root
    for sub in root.rglob("*"):
        if sub.is_dir():
            bins = [p for p in sub.glob("*.bin") if ".raw." not in p.name]
            if any("MCGS_DATACENTRE" in p.name for p in bins):
                return sub
    return None


def load_window_parser():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mcgs_window_convert", CORE / "mcgs-window-convert.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def stats_from_objects(objects):
    bins = sorted(p for p in objects.glob("*.bin") if ".raw." not in p.name)
    windows = [p for p in bins if "MCGS_WND_" in p.name]
    variables = None
    for p in bins:
        if "MCGS_DATACENTRE" in p.name:
            data = p.read_bytes()
            if len(data) >= 17:
                variables = struct.unpack_from("<H", data, 5)[0]
    controls, win_names = None, []
    try:
        parser = load_window_parser()
        controls = 0
        for p in windows:
            win = parser.parse_runtime(p.read_bytes())
            controls += len(win["controls"])
            win_names.append(win["name"])
    except Exception as exc:  # scan vẫn báo số object/cửa sổ
        log(f"Không đếm được control: {exc}")
    return {"objects": len(bins), "windows": len(windows),
            "controls": controls, "variables": variables,
            "window_names": win_names}


def extract_origin_version(objects_dir=None, mcp_bytes=None):
    """Đọc phiên bản McgsPro gốc từ MCGS_VERSION.bin hoặc từ nội dung file .MCP."""
    if objects_dir is not None:
        d = Path(objects_dir)
        for p in sorted(d.glob("*MCGS_VERSION.bin")):
            if ".raw." in p.name:
                continue
            raw = p.read_bytes()
            if len(raw) >= 4:
                n = struct.unpack_from("<I", raw, 0)[0]
                if 4 <= n <= len(raw) - 4:
                    txt = raw[4:4 + n].decode("utf-8", errors="ignore").strip("\x00").strip()
                    if txt:
                        return txt
    if mcp_bytes:
        m = re.search(
            rb"M\x00c\x00g\x00s\x00P\x00r\x00o\x00 \x00(?:\d\x00)+\.\x00(?:\d\x00)+\.\x00(?:\d\x00)+(?:[^\x00].|\x00[^\x00]){0,40}",
            mcp_bytes,
        )
        if m:
            raw_u16 = m.group(0)
            if len(raw_u16) % 2:
                raw_u16 = raw_u16[:-1]
            txt = raw_u16.decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
            if txt:
                return txt
    return ""


def build_version_compat(origin_version, mode):
    """Tính nhãn tên file & mô tả tương thích theo phiên bản gốc và chế độ khôi phục."""
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", origin_version or "")
    if not m:
        return "", "", "McgsPro 3.3.6 / 3.5.2"
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    v = f"{major}.{minor}.{patch}"
    if (major, minor) >= (3, 5):
        if mode == "partial":
            return (
                v,
                f"goc-{v}_mo-muot-{v}_ep-chay-3.3.6",
                f"Mở mượt trên McgsPro {v}+ · Ép chạy tương thích được trên McgsPro 3.3.6",
            )
        return (
            v,
            f"goc-{v}_mo-muot-{v}",
            f"Mở mượt trên McgsPro {v}+ (file gốc nguyên vẹn)",
        )
    if (major, minor, patch) >= (3, 3, 6):
        return (
            v,
            f"goc-{v}_mo-muot-3.3.6-3.5.2",
            "Mở mượt trên cả McgsPro 3.3.6 và 3.5.2",
        )
    if mode in ("full", "mcp_file"):
        return (
            v,
            f"goc-{v}_mo-muot-{v}-3.5.2",
            f"Mở mượt trên McgsPro {v} đến 3.5.2 (file gốc nguyên vẹn)",
        )
    return (
        v,
        f"goc-{v}_mo-muot-3.3.6-3.5.2",
        f"Bản gốc {v} · Đã dựng theo chuẩn mở mượt trên McgsPro 3.3.6 và 3.5.2",
    )


def scan(root):
    root = Path(root)
    if not root.exists():
        raise SystemExit(f"Đường dẫn không tồn tại: {root}")
    if root.is_file() and root.suffix.lower() == ".mcp":
        raw_mcp = root.read_bytes()
        locked = project_looks_locked(raw_mcp)
        origin_ver = extract_origin_version(mcp_bytes=raw_mcp)
        v_short, compat_tag, compat_summary = build_version_compat(origin_ver, "mcp_file")
        return {
            "input": str(root),
            "bk_found": False,
            "mode": "mcp_file",
            "mode_vi": "File .MCP lẻ (có mật khẩu)" if locked else
                       "File .MCP lẻ (không khóa mật khẩu)",
            "pair_dir": None,
            "objects_dir": None,
            "objects": None,
            "windows": None,
            "controls": None,
            "variables": None,
            "window_names": [],
            "losses": [],
            "origin_version": origin_ver,
            "version_short": v_short,
            "compat_file_tag": compat_tag,
            "compat_summary_vi": compat_summary,
        }
    bk = find_bk(root)
    pair = find_pair(root)
    objects = objects_dir_of(root)
    info = {"input": str(root), "bk_found": bk is not None,
            "mode": "full" if bk else "partial",
            "mode_vi": "Đầy đủ (có #BKCompreProj.bin)" if bk else
                       "Không đầy đủ (dịch ngược runtime)",
            "pair_dir": str(pair) if pair else None,
            "objects_dir": str(objects) if objects else None,
            "objects": None, "windows": None, "controls": None,
            "variables": None, "window_names": [],
            # Mode full giữ nguyên project gốc: không có losses runtime.
            "losses": [] if bk else LOSSES}
    origin_ver = ""
    if objects:
        info.update(stats_from_objects(objects))
        origin_ver = extract_origin_version(objects_dir=objects)
    elif pair:
        entries, _ = parse_index(pair)
        info["objects"] = len(entries)
        info["windows"] = sum(1 for e in entries
                              if e["name"].startswith("MCGS_WND_"))
        with ascii_temp_dir() as tmp:
            extract_objects(pair, tmp)
            info.update(stats_from_objects(tmp))
            origin_ver = extract_origin_version(objects_dir=tmp)
    elif bk:
        try:
            origin_ver = extract_origin_version(mcp_bytes=expand_mcgszipe(bk.read_bytes()))
        except Exception:
            origin_ver = ""
    else:
        raise SystemExit("Không tìm thấy context.dat/index.dat hay thư mục "
                         "objects đã trích xuất trong thư mục đã chọn")
    if not origin_ver and bk is not None:
        try:
            origin_ver = extract_origin_version(mcp_bytes=expand_mcgszipe(bk.read_bytes()))
        except Exception:
            pass
    v_short, compat_tag, compat_summary = build_version_compat(origin_ver, info["mode"])
    info["origin_version"] = origin_ver
    info["version_short"] = v_short
    info["compat_file_tag"] = compat_tag
    info["compat_summary_vi"] = compat_summary
    return info


def write_report(path, info, out_mcp, extra_lines):
    demo = os.environ.get("MCGS_DEMO") == "1"
    lines = ["# Báo cáo khôi phục MCGS", ""]
    if demo:
        lines += ["> **⚠ BẢN DEMO** — File này được tạo bằng bản dùng thử MCGS Recovery Tool (tối đa 3 lần khôi phục).", "> Liên hệ nhà cung cấp và nhập key full để bỏ cảnh báo demo.", ""]
    origin_ver = info.get("origin_version") or "không rõ"
    compat_summary = info.get("compat_summary_vi") or "McgsPro 3.3.6 / 3.5.2"
    lines += [
             f"- Trường hợp: **{info['mode_vi']}**",
             f"- Phiên bản gốc: **{origin_ver}**",
             f"- Tương thích mở file: **{compat_summary}**",
             f"- Object: {info['objects']}",
             f"- Cửa sổ: {info['windows']}",
             f"- Control: {info['controls']}",
             f"- Biến: {info['variables']}",
             f"- File xuất: `{out_mcp}`", ""]
    lines += extra_lines
    if info["mode"] == "partial":
        lines += ["", "## Mất mát đã biết (giới hạn của backup không upload)",
                  ""] + [f"- {x}" for x in LOSSES]
    else:
        lines += ["", "Backup có upload: file .MCP gốc được giải nén nguyên "
                  "vẹn, giữ group/comment/ảnh gốc."]
    lines += ["", "## Bước tiếp theo", "",
              f"1. Mở file .MCP bằng McgsPro phù hợp ({compat_summary}), Windows "
              "system locale Chinese (Simplified, Mainland China).",
              "2. Chạy config check (F4); lỗi driver/component thiếu trên máy "
              "không phải lỗi file khôi phục.",
              "3. Lưu một bản copy, đóng mở lại, rồi mới compile/nạp HMI."]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def assembler_classes_ok(classes_dir):
    """True khi co class chinh VA class noi bo tong hop ($1...).

    javac sinh McgsJetAssembler$1.class cho switch tren enum; goi chi
    co class chinh thi verify sap NoClassDefFoundError (loi v1.1.2).
    """
    d = Path(classes_dir)
    return (d / "McgsJetAssembler.class").exists() and any(
        d.glob("McgsJetAssembler$*.class"))


def require_assembler_classes(classes_dir):
    if not assembler_classes_ok(classes_dir):
        raise SystemExit(
            f"Thieu class assembler trong {classes_dir}: can ca "
            "McgsJetAssembler.class va McgsJetAssembler$*.class "
            "(class noi bo) - build lai exe bang BUILD-EXE.bat")


def _java_tool(name):
    if name == "java" and os.environ.get("MCGS_JAVA"):
        return os.environ["MCGS_JAVA"]
    home = os.environ.get("JAVA_HOME")
    if home:
        cand = Path(home) / "bin" / (name + (".exe" if os.name == "nt" else ""))
        if cand.exists():
            return str(cand)
    found = shutil.which(name)
    if not found:
        raise SystemExit(f"Không tìm thấy {name} để reset mật khẩu project")
    return found


# McgsPro project-password mechanism, proven 2026-12-29 by diffing the
# sample project before/after setting a project password in McgsPro
# 3.3.6: the first 64 bytes of every WndUser/WndControl/WndDevice/Stgy
# lbObjects blob are ECB-encrypted, System ACCESSRIGHT is encrypted
# whole (and grows by the UTF-16 password), and a System VERSION=1 row
# appears.  Everything else stays plaintext.  Unlocking therefore does
# not need the password: window/device/control headers are constant
# document prefixes, the Stgy blob is duplicated in plaintext inside
# System StgyAndTrigger[8:], and ACCESSRIGHT is duplicated in
# plaintext as the runtime MCGS_ACCESSRIGHT object in the same backup.
_DOC_TEXT = "MCGS-SET DOCUMENT;VERSION 01.00".encode("utf-16le")
HEADER_TEMPLATES = {
    "WndUser": (b"\x00\x00\x00\x00\xcd\xcc\xcc\xcc\xcc\x1c\xc8\x40"
                b"\xff\xfe\xff\x1f" + _DOC_TEXT),
    "WndControl": (b"\x00\x00\x00\x00\xcd\xcc\xcc\xcc\xcc\x1c\xc8\x40"
                   b"\xff\xfe\xff\x1f" + _DOC_TEXT),
    "WndDevice": (b"\x01\x00\x00\x00\x00\xcd\xcc\xcc\xcc\xcc\x1c\xc8\x40"
                  b"\xff\xfe\xff\x1f" + _DOC_TEXT),
}



def project_looks_locked(mcp_bytes):
    """Nhận diện project khóa mật khẩu bằng Python thuần, không cần Java.

    Project không khóa: header hằng MCGS-SET DOCUMENT xuất hiện nguyên
    văn trong mọi blob cửa sổ/thiết bị/control (mẫu thật: 43-45 lần).
    Project khóa: 64 byte đầu mỗi blob bị mã hóa nên mẫu đầy đủ biến
    mất hoàn toàn, HOẶC file Jet vẫn còn trang rác cũ chứa mẫu nhưng
    bảng System mang dòng ASCII `VERSION` đánh dấu định dạng khóa.
    """
    if b"VERSION" in mcp_bytes:
        return True
    return not any(mcp_bytes.count(t) for t in
                   set(HEADER_TEMPLATES.values()))


def _run_java(cmd, env, what):
    """Chạy Java, lỗi thì hiện thông điệp thật của assembler trong log
    (trước đây check=True nuốt stderr, chỉ còn traceback Python)."""
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env,
                          creationflags=NO_WINDOW)
    if proc.returncode != 0:
        for line in (proc.stderr + proc.stdout).splitlines():
            if line.strip():
                log(f"[XX] {line.strip()}")
        raise SystemExit(
            f"{what} thất bại (Java mã {proc.returncode}), "
            "xem thông điệp assembler ở trên")
    return proc

def _blob_bytes(value):
    import base64
    if isinstance(value, dict) and "binary" in value:
        return base64.b64decode(value["binary"])
    return None


def _set_blob(row, col, raw):
    import base64
    row[col] = {"binary": base64.b64encode(raw).decode()}


def unlock_seed(seed, runtime_accessright):
    """Strip McgsPro project-password encryption from a dumpfull seed.

    Returns stats dict.  Raises SystemExit when the project looks
    password-protected but a plaintext source needed to restore it is
    missing, rather than emitting a half-unlocked file.
    """
    stats = {"headers": 0, "stgy": 0, "accessright": False,
             "version_row": False, "was_locked": False}
    sys_rows = seed.get("System", {}).get("rows", [])
    by_name = {str(r.get("strName") or ""): r for r in sys_rows}
    # Window / device / control headers: constant prefix, body plaintext.
    for table, template in HEADER_TEMPLATES.items():
        for row in seed.get(table, {}).get("rows", []):
            raw = _blob_bytes(row.get("lbObjects"))
            if raw is None or len(raw) < len(template):
                continue
            if raw[:len(template)] == template:
                continue
            # Only restore when the unencrypted tail still matches the
            # known document prefix (same McgsPro document version).
            if raw[64:len(template)] != template[64:]:
                raise SystemExit(
                    f"{table} header không khớp mẫu McgsPro đã biết; "
                    "dừng gỡ mật khẩu để tránh hỏng file")
            _set_blob(row, "lbObjects", template + raw[len(template):])
            stats["headers"] += 1
    # Strategy blob: plaintext copy inside StgyAndTrigger[8:].
    sat_row = by_name.get("StgyAndTrigger")
    sat = _blob_bytes(sat_row.get("lbContext")) if sat_row else None
    for row in seed.get("Stgy", {}).get("rows", []):
        raw = _blob_bytes(row.get("lbObjects"))
        if raw is None:
            continue
        if sat is not None and len(sat) >= 8 + len(raw):
            plain = sat[8:8 + len(raw)]
            if plain != raw:
                if plain[64:] != raw[64:]:
                    raise SystemExit(
                        "Stgy không khớp bản plaintext trong "
                        "StgyAndTrigger; dừng gỡ mật khẩu")
                _set_blob(row, "lbObjects", plain)
                stats["stgy"] += 1
        elif raw[:2] != b"\x07\x00":
            raise SystemExit(
                "Stgy bị mã hóa nhưng không có StgyAndTrigger "
                "plaintext để khôi phục header")
    # ACCESSRIGHT: encrypted whole (và bản runtime MCGS_ACCESSRIGHT ở
    # McgsPro 3.3.2 vẫn mang cờ mật khẩu gốc khiến McgsPro 3.3.6 tự
    # mã hóa lại file ngay khi mở). Bỏ dòng ACCESSRIGHT khi project bị
    # khóa mật khẩu để mở thẳng không hỏi mật khẩu (đã kiểm chứng).
    drop_accessright = False
    acc_row = by_name.get("ACCESSRIGHT")
    if acc_row is not None:
        raw = _blob_bytes(acc_row.get("lbContext"))
        if raw is not None and not raw.startswith(b"\xff\xfe\xff"):
            drop_accessright = True
            stats["accessright"] = True
    # VERSION row marks the password-encrypted format; original
    # unprotected projects do not carry it.
    kept = []
    for row in sys_rows:
        name = str(row.get("strName") or "")
        if name == "VERSION":
            stats["version_row"] = True
        elif name == "ACCESSRIGHT" and drop_accessright:
            continue
        else:
            kept.append(row)
    if "System" in seed:
        seed["System"]["rows"] = kept
    stats["was_locked"] = bool(stats["headers"] or stats["stgy"]
                               or stats["accessright"]
                               or stats["version_row"])
    return stats


def runtime_accessright_of(info, root):
    """Plaintext MCGS_ACCESSRIGHT runtime object from the backup."""
    objects = info.get("objects_dir")
    if objects:
        for p in sorted(Path(objects).glob("*MCGS_ACCESSRIGHT.bin")):
            if ".raw." not in p.name:
                return p.read_bytes()
    pair = info.get("pair_dir")
    if pair:
        entries, context = parse_index(Path(pair))
        for e in entries:
            if e["name"] == "MCGS_ACCESSRIGHT":
                segment = context[e["offset"]:e["offset"] + e["size"]]
                return (expand_mcgszipe(segment)
                        if segment[:8] == b"MCGSZIPE" else segment)
    return None


def reset_project_password(mcp_bytes, out_mcp, runtime_accessright=None,
                           only_if_locked=False):
    """Rebuild an uploaded .MCP into a fresh Jet file with the McgsPro
    project-open password removed (see unlock_seed), preserving all
    tables/rows/blobs and runtime SecurityUser accounts untouched.
    The fresh Jet file also carries no Jet database password.
    Returns (jet_password_present, unlock_stats).  Only call for a
    project the operator is authorized to recover.
    """
    import hashlib
    if only_if_locked and not project_looks_locked(mcp_bytes):
        # Không khóa: đi thẳng, giữ nguyên từng byte, không dumpfull.
        # (Đường dumpfull từng fail trên Windows và vốn không cần thiết
        # khi header hằng còn nguyên văn.)
        out_mcp.parent.mkdir(parents=True, exist_ok=True)
        out_mcp.write_bytes(mcp_bytes)
        log("Không phát hiện mật khẩu mở project, giữ nguyên file gốc.")
        return False, {"headers": 0, "stgy": 0, "accessright": False,
                       "version_row": False, "was_locked": False}
    with ascii_temp_dir() as tmp:
        src = tmp / "project.mcp"
        src.write_bytes(mcp_bytes)
        stage = tmp / "java-stage"
        (stage / "jars").mkdir(parents=True)
        shutil.copy2(CORE / "McgsJetAssembler.java",
                     stage / "McgsJetAssembler.java")
        for jar in (CORE / "jars").glob("*.jar"):
            shutil.copy2(jar, stage / "jars" / jar.name)
        sep0 = ";" if os.name == "nt" else ":"
        cp = sep0.join(str(j) for j in sorted((stage / "jars").glob("*.jar")))
        prebuilt = os.environ.get("MCGS_ASSEMBLER_CLASSES")
        if prebuilt and assembler_classes_ok(prebuilt):
            classes = Path(prebuilt)
        else:
            classes = tmp / "classes"
            _run_java([_java_tool("javac"), "-encoding", "UTF-8",
                       "-cp", cp, "-d", str(classes),
                       str(stage / "McgsJetAssembler.java")],
                      dict(os.environ, PYTHONUTF8="1"),
                      "Biên dịch McgsJetAssembler")
        require_assembler_classes(classes)
        sep = ";" if os.name == "nt" else ":"
        java_cp = f"{classes}{sep}{cp}"
        env = dict(os.environ, PYTHONUTF8="1", LANG="C.UTF-8")
        dump_json = tmp / "project.json"
        proc = _run_java(
            [_java_tool("java"), "-Dfile.encoding=UTF-8", "-cp", java_cp,
             "McgsJetAssembler", "dumpfull", str(src), str(dump_json)],
            env, "Đọc project bằng McgsJetAssembler (dumpfull)")
        jet_pw = "jet_password_present=true" in proc.stderr
        for line in proc.stderr.splitlines():
            log(line)
        seed = json.loads(dump_json.read_text(encoding="utf-8"))
        stats = unlock_seed(seed, runtime_accessright)
        if only_if_locked and not stats["was_locked"] and not jet_pw:
            # Tự động kiểm tra: không có mật khẩu project/Jet thì giữ
            # nguyên file gốc từng byte, không dựng lại.
            out_mcp.parent.mkdir(parents=True, exist_ok=True)
            out_mcp.write_bytes(mcp_bytes)
            log("Không phát hiện mật khẩu mở project, giữ nguyên file gốc.")
            return jet_pw, stats
        log(f"Gỡ mật khẩu project: header khôi phục "
            f"{stats['headers']}, Stgy {stats['stgy']}, ACCESSRIGHT "
            f"{'đã gỡ khóa' if stats['accessright'] else 'không mã hóa'}, "
            f"VERSION row {'đã xóa' if stats['version_row'] else 'không có'}")
        # Blobs to binary_file to keep JSON small; preserve autonumber.
        for table, defn in seed.items():
            auto = [f["name"] for f in defn["fields"]
                    if f.get("auto_increment")]
            if auto and defn["rows"]:
                vals = [r[auto[0]] for r in defn["rows"]
                        if isinstance(r.get(auto[0]), int)]
                if vals:
                    defn["last_auto_number"] = max(vals)
            for ri, row in enumerate(defn["rows"]):
                for col, value in list(row.items()):
                    if isinstance(value, dict) and "binary" in value:
                        import base64
                        raw = base64.b64decode(value["binary"])
                        fn = f"blobs/{table}_{ri:03d}_{col}.bin"
                        (tmp / fn).parent.mkdir(parents=True, exist_ok=True)
                        (tmp / fn).write_bytes(raw)
                        row[col] = {"binary_file": fn,
                                    "sha256": hashlib.sha256(raw).hexdigest()}
        (tmp / "recovered.json").write_text(
            json.dumps(seed, ensure_ascii=False), encoding="utf-8")
        staged = tmp / "reset-staged.mcp"
        proc = _run_java(
            [_java_tool("java"), "-Dfile.encoding=UTF-8", "-cp", java_cp,
             "McgsJetAssembler", str(tmp / "recovered.json"), str(staged)],
            env, "Lắp lại file .MCP bằng McgsJetAssembler")
        for line in proc.stdout.splitlines():
            log(line)
        out_mcp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(staged, out_mcp)
        return jet_pw, stats


def recover(root, out_mcp, report, replace_plugins=False,
            reset_password=False):
    root, out_mcp, report = Path(root), Path(out_mcp), Path(report)
    info = scan(root)
    log(f"Trường hợp: {info['mode_vi']}")
    log(f"Object {info['objects']}, cửa sổ {info['windows']}, "
        f"control {info['controls']}, biến {info['variables']}")
    out_mcp.parent.mkdir(parents=True, exist_ok=True)
    extra = []
    plugin_replaced = plugin_kept = None
    if info["mode"] == "mcp_file":
        data = root.read_bytes()
        if reset_password:
            log("Tự kiểm tra và gỡ mật khẩu file .MCP lẻ...")
            jet_pw, stats = reset_project_password(
                data, out_mcp,
                runtime_accessright=None,
                only_if_locked=True)
            extra.append(
                ("- **Đã gỡ mật khẩu mở project trên file .MCP lẻ**: "
                 if stats["was_locked"] or jet_pw else
                 "- Tự kiểm tra mật khẩu mở project: ")
                + (f"khôi phục {stats['headers']} header cửa sổ/thiết bị, "
                   f"{stats['stgy']} header chiến lược, gỡ ACCESSRIGHT mã hóa "
                   "và xóa dấu VERSION; " if stats["was_locked"] else
                   "không phát hiện mã hóa mật khẩu project; ")
                + ("có mật khẩu database Jet và đã bỏ; " if jet_pw
                   else "không phát hiện mật khẩu database Jet; ")
                + "toàn bộ cửa sổ, dữ liệu, biến, chiến lược và tài khoản "
                  "runtime (SecurityUser) giữ nguyên.")
        else:
            out_mcp.write_bytes(data)
            log(f"Đã sao chép {root.name} -> {out_mcp} ({len(data)} byte)")
        extra.append(f"- Nguồn: file .MCP lẻ `{root.name}`.")
    elif info["mode"] == "full":
        bk = find_bk(root)
        data = expand_mcgszipe(bk.read_bytes())
        if reset_password:
            log("Tự kiểm tra mật khẩu mở project...")
            jet_pw, stats = reset_project_password(
                data, out_mcp,
                runtime_accessright=runtime_accessright_of(info, root),
                only_if_locked=True)
            extra.append(
                ("- **Đã gỡ mật khẩu mở project** (tool tự phát hiện và "
                 "xử lý; chỉ dùng cho project được chủ sở hữu ủy quyền): "
                 if stats["was_locked"] or jet_pw else
                 "- Tự kiểm tra mật khẩu mở project: ")
                + (f"khôi phục {stats['headers']} header cửa sổ/thiết bị, "
                   f"{stats['stgy']} header chiến lược, ACCESSRIGHT từ "
                   "object runtime và xóa dấu VERSION của định dạng "
                   "mã hóa; " if stats["was_locked"] else
                   "không phát hiện mã hóa mật khẩu project; ")
                + ("có mật khẩu database Jet và đã bỏ; " if jet_pw
                   else "không phát hiện mật khẩu database Jet; ")
                + "toàn bộ bảng/dữ liệu và tài khoản/mật khẩu runtime "
                  "(SecurityUser) giữ nguyên. Mật khẩu riêng từng cửa sổ "
                  "và mật khẩu đăng nhập runtime không bị thay đổi. "
                  "Hãy mở kiểm chứng bằng McgsPro trước khi nạp HMI; "
                  "nếu vẫn bị hỏi mật khẩu, gửi ảnh hộp thoại để xử lý "
                  "tiếp, đừng nạp đè lên máy đang chạy.")
        else:
            out_mcp.write_bytes(data)
            log(f"Đã giải nén {bk.name} -> {out_mcp} ({len(data)} byte)")
        extra.append("- Nguồn: #BKCompreProj.bin giải nén MCGSZIPE+zlib.")
        if replace_plugins:
            extra.append("- Tùy chọn thay bảng thiếu component không áp "
                         "dụng: file .MCP gốc giữ nguyên bảng thật; máy "
                         "thiếu component ActiveX vẫn cần cài component "
                         "để bảng hiện/compile.")
    else:
        with ascii_temp_dir() as tmp:
            if info["objects_dir"]:
                objects = Path(info["objects_dir"])
            else:
                objects = tmp / "objects"
                log("Đang trích xuất object từ context.dat...")
                extract_objects(Path(info["pair_dir"]), objects)
            work = tmp / "work"
            cmd = [sys.executable, str(CORE / "rebuild.py"),
                   "--objects", str(objects), "--work", str(work),
                   "--out", str(out_mcp), "--force"]
            if replace_plugins:
                cmd.append("--replace-missing-plugins")
            log("Đang dịch ngược runtime và lắp file .MCP...")
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True,
                                    encoding="utf-8", errors="replace",
                                    env=dict(os.environ, PYTHONUTF8="1",
                                             PYTHONIOENCODING="utf-8"),
                                    creationflags=NO_WINDOW)
            device_summaries = []
            downgraded_styles = {}
            for line in proc.stdout:
                line = line.rstrip()
                m = re.match(r"MCGS_PLUGIN_REPLACE replaced=(\d+) "
                             r"kept=(\d+)", line)
                if m:
                    plugin_replaced, plugin_kept = int(m.group(1)), int(m.group(2))
                    continue
                if line.startswith("STYLE_DOWNGRADED: "):
                    parts = line[len("STYLE_DOWNGRADED: "):].split("|")
                    if len(parts) >= 3:
                        k = (parts[0], parts[1])
                        downgraded_styles[k] = downgraded_styles.get(k, 0) + 1
                    continue
                if line.startswith("DEVICE_SUMMARY: "):
                    try:
                        item = json.loads(line[len("DEVICE_SUMMARY: "):])
                        device_summaries.append(item)
                        st_raw = item.get("status")
                        st = "OK" if st_raw == "ok" else ("DỰ PHÒNG (giữ đủ biến)" if st_raw == "fallback" else "CẦN THÊM TAY")
                        conn = f" [{item['conn']}]" if item.get("conn") else ""
                        log(f"[Thiết bị] {item.get('parent','')} -> {item.get('name','')} | "
                            f"Driver: {item.get('driver','')} ({item.get('ui','')}) | "
                            f"{item.get('channels',0)} kênh{conn} | {st}")
                    except Exception:
                        pass
                    continue
                log(line)
            if proc.wait() != 0:
                raise SystemExit("Pipeline dịch ngược thất bại, xem log ở trên")
        if downgraded_styles:
            total_dg = sum(downgraded_styles.values())
            summary_dg = ", ".join(
                f"{cnt}x {kind} style={old_s}->0"
                for (kind, old_s), cnt in sorted(downgraded_styles.items())
            )
            msg_dg = (
                f"Ép chạy tương thích: đã hạ kiểu giao diện đời cao ({summary_dg}) "
                f"cho {total_dg} control về style chuẩn để mở chạy được trên cả "
                "McgsPro 3.3.6 và 3.5.2 (giữ nguyên vị trí, biến và logic)."
            )
            log(f"[!!] {msg_dg}")
            extra.append(f"- ⚠ {msg_dg}")
        if device_summaries:
            extra.append("")
            extra.append("## Danh sách Thiết bị & Driver PLC trong project")
            extra.append("")
            extra.append("| Thiết bị cha | Thiết bị | Driver | File `.ui` | Kết nối | Kênh | Trạng thái |")
            extra.append("| :--- | :--- | :--- | :--- | :--- | ---: | :--- |")
            for d in device_summaries:
                st_raw = d.get("status")
                if st_raw == "ok":
                    st = "Đã khôi phục"
                elif st_raw == "fallback":
                    st = "Đã giữ nguyên (dự phòng, đủ biến)"
                else:
                    st = f"Cần thêm thủ công ({d.get('reason','')})"
                extra.append(
                    f"| {d.get('parent','')} | {d.get('name','')} | {d.get('driver','')} | "
                    f"`{d.get('ui','')}` | {d.get('conn','')} | {d.get('channels',0)} | {st} |"
                )
            fb_devs = [d for d in device_summaries if d.get("fallback_channels")]
            if fb_devs:
                extra.append("")
                extra.append("### Bảng ánh xạ Kênh – Biến (thiết bị dự phòng)")
                for d in fb_devs:
                    extra.append(f"\n- **{d.get('parent','')} -> {d.get('name','')}** (`{d.get('driver','')}` / `{d.get('ui','')}`):")
                    extra.append("")
                    extra.append("| Kênh | Biến gắn trong MCGS |")
                    extra.append("| ---: | :--- |")
                    for ch_idx, var_name in d["fallback_channels"]:
                        extra.append(f"| CH{ch_idx:04d} | `{var_name}` |")
        extra.append("- Nguồn: dịch ngược runtime (không có #BKCompreProj.bin).")
        if reset_password:
            extra.append(
                "- Tùy chọn reset mật khẩu mở project: backup không "
                "upload không mang mật khẩu mở project, file khôi phục "
                "mở trực tiếp bằng McgsPro; mật khẩu user runtime để "
                "trống như ghi ở phần mất mát, đặt lại trong McgsPro.")
        if plugin_replaced:
            log(f"Đã thay {plugin_replaced} control plugin thiếu "
                "component bằng ô ghi chú label.")
            extra.append(
                f"- Đã thay **{plugin_replaced} control plugin** thiếu "
                "component ActiveX (AlarmTableView/AlarmScrollBar/"
                "DrawRecipe) bằng ô ghi chú label cùng vị trí/tên để "
                "compile được. Dữ liệu Recipe/báo lỗi trong project giữ "
                "nguyên; ô ghi chú chỉ là chỗ giữ vị trí, không phải "
                "bảng thật. Cài component ActiveX rồi chạy lại khôi "
                "phục **không** chọn thay thế để lấy bảng thật.")
        if plugin_kept:
            if replace_plugins:
                extra.append(
                    f"- ⚠ Còn **{plugin_kept} control plugin** giữ "
                    "nguyên vì không tìm được label mẫu để thay: cần "
                    "cài component ActiveX tương ứng, nếu không bảng "
                    "không hiện và F7 compile sẽ báo lỗi component.")
            else:
                extra.append(
                    f"- ⚠ Có **{plugin_kept} control plugin** "
                    "(AlarmTableView/AlarmScrollBar/DrawRecipe) giữ "
                    "nguyên vì tùy chọn thay thế đang tắt: máy thiếu "
                    "component ActiveX sẽ không hiện bảng và F7 compile "
                    "báo lỗi. Bật tùy chọn thay bằng ô ghi chú nếu "
                    "chưa cài được component.")
    write_report(report, info, out_mcp, extra)
    log(f"Xong: {out_mcp} ({out_mcp.stat().st_size} byte)")
    log(f"Báo cáo: {report}")
    return info


def main(argv):
    if len(argv) == 3 and argv[1] == "scan":
        print(json.dumps(scan(argv[2]), ensure_ascii=False))
        return 0
    if len(argv) >= 5 and argv[1] == "recover":
        replace_plugins = "--replace-missing-plugins" in argv[2:]
        reset_password = "--reset-project-password" in argv[2:]
        args = [a for a in argv[2:]
                if a not in ("--replace-missing-plugins",
                             "--no-replace-missing-plugins",
                             "--reset-project-password")]
        if len(args) == 3:
            recover(args[0], args[1], args[2],
                    replace_plugins=replace_plugins,
                    reset_password=reset_password)
            return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except SystemExit as exc:
        if isinstance(exc.code, str) and exc.code:
            print(f"[XX] {exc.code}", flush=True)
            raise SystemExit(1)
        raise
    except Exception as exc:  # không để traceback thô lên log khách
        print(f"[XX] Lỗi không mong đợi: {type(exc).__name__}: {exc}",
              flush=True)
        raise SystemExit(1)
