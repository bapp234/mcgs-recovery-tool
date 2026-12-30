#!/usr/bin/env python3
"""Reproducible rebuild pipeline: runtime objects -> converters -> Jet assembler.

Regenerates recovered-full-v3.mcp (McgsPro 3.3.6 editor project) from the
extracted runtime objects, using the existing converters unchanged:

  mcgs-datacentre-to-objdata.py    MCGS_DATACENTRE -> System/ObjData
  mcgs-device-convert.py           MCGS_DEV -> WndDevice, MCGS_CTRLDOC -> WndControl
  mcgs-window-convert.py           MCGS_WND_* (06..46) -> WndUser lbObjects
  mcgs-strategy-convert.py         MCGS_STGY -> Stgy + Trigger_* + StgyAndTrigger
  mcgs-language-security-convert.py language_*/GROUPUSER/VERSION ->
                                   MCGSLINGUIST, MCGSVER, SecurityGroup/User
  McgsJetAssembler.java            recovered.json -> fresh Jet4 (V2000) .mcp

Schema (fields/indexes) and the editor-only System defaults come from
seed-with-linguist.json; no sample .MCP rows/blobs are read.  System rows
with no converter are assembled here from runtime objects / seed defaults
exactly as in recovered-full-v2.mcp (see build_system_rows).

TYPEINFO (System iID 10) has no runtime source, but omitting it breaks
every 0x503d plugin control (AlarmTableView/AlarmScrollBar/DrawRecipe):
with the ActiveX components installed and zh-CN locale, the original
project renders its Recipe/alarm tables while a TYPEINFO-less recovered
project shows blank rectangles and F4 errors 构件不支持或动态库路径不匹配
+ 数据读取失败 on all plugin controls, even though the converted plugin
payloads differ from the editor originals only in uninitialized GBK
font-face padding bytes.  TYPEINFO is the editor's class/type registry
(plugin classes, control classes, system functions, devices, variable
members); the editor needs the plugin class entries to load 0x503d
controls.  The default blob is therefore the McgsPro 3.3.6 template in
core/typeinfo_336.bin (extracted from the G-series 1024x600 sample
project shipped in the official 3.3.6.6354 installer, which contains
the AlarmTableView/AlarmScrollBar/DrawRecipe class entries); the editor
regenerates/updates TYPEINFO on save.  Override with --typeinfo-blob,
or omit with --no-typeinfo (plugin tables will not render).

Differences from v2 by default: Stgy last_auto_number=1 (sample's next
autonumber is 2; v2 left it at 1).  Everything else reproduces v2 row/blob
content.  Fix hooks: --typeinfo-blob, --table-order sample,
--stgy-last-auto, --tpc-size, --comm-ip, --compare-v2.

Usage:
  python3 rebuild_v3.py [--out recovered-full-v3.mcp] [--force]
                        [--typeinfo-blob TYPEINFO.bin]
                        [--table-order seed|sample] [--compare-v2]
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

CORE = Path(__file__).resolve().parent
# Windows: converter/javac/java chạy ngầm, không bật terminal đen.
NO_WINDOW = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
DEF_OBJECTS = CORE / "objects"
DEF_CONVERTERS = CORE
DEF_SEED = CORE / "seed-with-linguist.json"
DEF_LINGUIST_TEMPLATE = CORE / "linguist_336.bin"
DEF_ASSEMBLER_SRC = CORE / "McgsJetAssembler.java"
DEF_JARS = CORE / "jars"
DEF_OUT = Path.cwd() / "recovered.mcp"
DEF_WORK = Path.cwd() / "mcgs-rebuild-work"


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


def java_tool(name):
    import os
    # Runtime portable nhúng trong exe: java.exe từ Temurin JRE đóng kèm.
    if name == "java" and os.environ.get("MCGS_JAVA"):
        return os.environ["MCGS_JAVA"]
    home = os.environ.get("JAVA_HOME")
    if home:
        cand = Path(home) / "bin" / (name + (".exe" if os.name == "nt" else ""))
        if cand.exists():
            return str(cand)
    found = shutil.which(name)
    if not found:
        raise SystemExit(f"Không tìm thấy {name}: cài JDK 17+ và đặt JAVA_HOME hoặc thêm vào PATH")
    return found

# Table creation order in the sample .MCP (MSysObjects Id order).  The seed
# JSON order (ASCII sort, Data after DDE*) is what v2 used.
SAMPLE_TABLE_ORDER = ["Alarm", "Data", "DDEConnection", "DDEConnectionPoint",
                      "SecurityGroup", "SecurityUser", "Stgy", "System",
                      "Trigger", "WndControl", "WndDevice", "WndUser"]

# Editor-only System defaults with no runtime/converter source, as in v2.
STRINGTABLE = bytes.fromhex(
    "01000000010000000100000004cbcecce5000000000000000000000000")
# COMM_CFG tail after the IP text: port/flags + Emulator\BZMcgs1060.ini +
# resolution text + zero words (v2 construction, IP 127.0.0.1).
COMM_CFG_TAIL = bytes.fromhex(
    "2b99000001000000c01200000100000000000000"
    "fffeff1745006d0075006c00610074006f0072005c0042005a004d006300670073"
    "0031003000360030002e0069006e006900"
    "fffeff0d0768c6512000310030003200340020002a002000360030003000"
    "000000000000000000000000010000000000000000000000")


def etext(value):
    """Editor MFC Unicode CString: ff fe ff <len> + UTF-16LE."""
    raw = value.encode("utf-16le")
    units = len(raw) // 2
    if units < 0xFF:
        return b"\xff\xfe\xff" + bytes([units]) + raw
    return b"\xff\xfe\xff\xff" + struct.pack("<H", units) + raw


def run(cmd, **kw):
    """Chạy subprocess, stream stdout; lỗi thì hiện stderr thật của
    tiến trình con (trước đây check=True nuốt stderr của Java, log
    khách chỉ còn traceback Python, không biết assembler chết vì gì)."""
    print("+", " ".join(str(c) for c in cmd), flush=True)
    kw.setdefault("creationflags", NO_WINDOW)
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    kw.setdefault("env", env)
    proc = subprocess.run([str(c) for c in cmd], capture_output=True,
                          text=True, encoding="utf-8", errors="replace",
                          **kw)
    if proc.stdout:
        print(proc.stdout, end="" if proc.stdout.endswith("\n") else "\n",
              flush=True)
    if proc.returncode != 0:
        for line in (proc.stderr or "").splitlines():
            if line.strip():
                print(f"[XX] {line.strip()}", flush=True)
        raise SystemExit(
            f"Lệnh thất bại (mã {proc.returncode}): "
            f"{' '.join(str(c) for c in cmd[:3])}... "
            "xem thông điệp ở trên")
    if proc.stderr:
        print(proc.stderr, end="" if proc.stderr.endswith("\n") else "\n",
              file=sys.stderr, flush=True)
    return proc


def run_capture(cmd):
    """run() variant that echoes and returns stdout (for counting)."""
    print("+", " ".join(str(c) for c in cmd), flush=True)
    env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    proc = subprocess.run([str(c) for c in cmd],
                          capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env,
                          creationflags=NO_WINDOW)
    if proc.stdout:
        print(proc.stdout, end="" if proc.stdout.endswith("\n") else "\n",
              flush=True)
    if proc.returncode != 0:
        for line in (proc.stderr or "").splitlines():
            if line.strip():
                print(f"[XX] {line.strip()}", flush=True)
        raise SystemExit(
            f"Lệnh thất bại (mã {proc.returncode}), xem thông điệp ở trên")
    if proc.stderr:
        print(proc.stderr, end="" if proc.stderr.endswith("\n") else "\n",
              file=sys.stderr, flush=True)
    return proc.stdout


def ascii_work_dir(requested):
    """Return a work dir whose path is ASCII-only on Windows.

    javac/java decode filename arguments with the native codepage, so a
    work/core/output path containing Vietnamese diacritics (e.g. under
    C:\\Users\\Ngô Hoàng Sang\\AppData\\Local\\Temp) reaches javac mangled
    and fails with "Invalid filename" despite -encoding UTF-8.
    """
    if os.name != "nt" or str(requested).isascii():
        return requested
    drive = os.environ.get("SystemDrive", "C:")
    for base in (Path(drive + "\\"), Path("C:\\")):
        try:
            base.mkdir(parents=True, exist_ok=True)
            cand = Path(tempfile.mkdtemp(prefix="mcgs-rebuild-work-",
                                          dir=str(base)))
            if str(cand).isascii():
                print(f"Work dir có dấu -> chuyển sang ASCII: {cand}")
                return cand
            shutil.rmtree(cand, ignore_errors=True)
        except OSError:
            continue
    return requested


def find_object(objects, suffix):
    hits = sorted(p for p in objects.glob("*" + suffix)
                  if ".raw." not in p.name)
    if len(hits) != 1:
        raise SystemExit(f"expected one *{suffix} in {objects}, got {hits}")
    return hits[0]


class Cursor:
    def __init__(self, buf, pos=0):
        self.buf, self.pos = buf, pos

    def take(self, n):
        chunk = self.buf[self.pos:self.pos + n]
        if len(chunk) != n:
            raise ValueError(f"EOF at {self.pos}, need {n}")
        self.pos += n
        return chunk

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def text(self):
        return self.take(self.u32()).decode("utf-8")


def window_header(data):
    """Runtime window header: u32 id, name/note/title texts, 17 words."""
    c = Cursor(data)
    wid = c.u32()
    name, note, title = c.text(), c.text(), c.text()
    words = [c.u32() for _ in range(17)]
    return wid, name, note, title, words


def recipe_editor_blob(runtime):
    """MCGS_RECIPE_GR1 runtime -> editor System/MCGS_RECIPE_GR1 blob.

    Editor blob: float version 320.101 + etext(name) + '.' word +
    etext('') + etext(label) + type + (etext(var1)+etext(var2)+word)*n +
    etext('') + etext('0')*n.  The leading float is the recipe class
    version (cf. control version floats, e.g. 0x5033 = 323.1); writing
    0 there makes McgsPro reject the group definition, so F4 reports
    所选配方组不存在，请重新进行关联 (selected recipe group does not
    exist) on the DrawRecipe control even though MCGS_RECIPE_DATA and
    the group blob are otherwise byte-identical to the editor original
    (verified 2026-12-29 against chuong_trinh.MCP: 320.101 is the only
    differing field).  Runtime tail after the fields is all zeros.
    """
    if len(runtime) < 16 or runtime[4] != 0:
        raise ValueError("unexpected recipe runtime header")
    name = runtime[5:runtime.index(b".", 5)].decode("utf-8")
    c = Cursor(runtime, 16)
    label, typ = c.text(), c.u32()
    fields = []
    while True:
        save = c.pos
        try:
            var1, var2, word = c.text(), c.text(), c.u32()
        except (ValueError, UnicodeDecodeError):
            c.pos = save
            break
        if not var1 or not var2:
            # Terminator field ('.', '', 0); rest of runtime is zeros.
            if var1 not in ("", "."):
                c.pos = save
            break
        fields.append((var1, var2, word))
    if any(runtime[c.pos:]):
        raise ValueError("recipe runtime tail is not all zeros; "
                         "supply --recipe-blob instead")
    out = struct.pack("<f", 320.101) + etext(name) + struct.pack("<I", 0x2E)
    out += etext("") + etext(label) + struct.pack("<I", typ)
    for var1, var2, word in fields:
        out += etext(var1) + etext(var2) + struct.pack("<I", word)
    out += struct.pack("<I", 1) + ".".encode("utf-16le")
    out += etext("") + etext("0") * len(fields)
    return name, out


def seed_blob(seed, table, name):
    for row in seed[table]["rows"]:
        if row.get("strName") == name:
            blob = row["lbContext"]
            if "binary" in blob:
                return base64.b64decode(blob["binary"])
            return (DEF_SEED.parent / blob["binary_file"]).read_bytes()
    raise KeyError(f"seed {table}/{name} not found")


def build_system_rows(args, seed, objects, blobs, recipes):
    """System rows in sample iID order; TYPEINFO (10) from the 3.3.6
    template by default (see module docstring: plugin controls do not
    render without it), --typeinfo-blob overrides, --no-typeinfo omits."""
    # TPCInfo: seed template text patched to the runtime resolution.
    tpc = seed_blob(seed, "System", "TPCInfo")
    sig, text = tpc[:8], tpc[8:].decode("utf-16le")
    w, h = args.resolution
    text = text.replace("(800x480)", f"({w}x{h})").replace(
        ":800:480:", f":{w}:{h}:")
    rows = [
        (1, "MCGSVER", blobs["MCGSVER"]),
        (2, "TPCInfo", sig + text.encode("utf-16le")),
        (3, "MCGSTPCSize", (str(args.tpc_size) + "\0").encode("utf-16le")),
        (4, "ProWndBGColor", seed_blob(seed, "System", "ProWndBGColor")),
        (5, "STRINGTABLE", STRINGTABLE),
        (6, "VARCOLLECTTABLE",
         find_object(objects, "VARCOLLECTTABLE.bin").read_bytes()),
        (7, "MCGS_DATASAVEOUTERINFO",
         seed_blob(seed, "System", "MCGS_DATASAVEOUTERINFO")),
        (8, "McgsEmbededSaveDBConfig", b"\0" * 8),
        (9, "COMM_CFG", struct.pack("<I", 0) + etext(args.comm_ip)
         + COMM_CFG_TAIL),
    ]
    typeinfo = None
    if args.no_typeinfo:
        print("WARNING: TYPEINFO (System iID 10) omitted by "
              "--no-typeinfo; plugin tables (Recipe/alarm) will not "
              "render in McgsPro", file=sys.stderr)
    elif args.typeinfo_blob:
        typeinfo = Path(args.typeinfo_blob).read_bytes()
    else:
        template = CORE / "typeinfo_336.bin"
        if template.exists():
            typeinfo = template.read_bytes()
        else:
            print("WARNING: TYPEINFO template core/typeinfo_336.bin "
                  "missing; plugin tables (Recipe/alarm) will not "
                  "render in McgsPro", file=sys.stderr)
    if typeinfo is not None:
        rows.append((10, "TYPEINFO", typeinfo))
    rows += [
        (11, "ObjData", blobs["ObjData"]),
    ]
    if recipes:
        rows.append((
            12,
            "MCGS_RECIPE_DATA",
            struct.pack("<I", len(recipes)) + b"".join(etext(n) for n, _ in recipes),
        ))
    rows += [
        (13, "MCGSLINGUIST", blobs["MCGSLINGUIST"]),
        (14, "MCGS_DATABASECONNECT_DATA",
         seed_blob(seed, "System", "MCGS_DATABASECONNECT_DATA")),
        (15, "MCGSEXPIRY", seed_blob(seed, "System", "MCGSEXPIRY")),
    ]
    acc_hits = sorted(p for p in objects.glob("*MCGS_ACCESSRIGHT.bin")
                      if ".raw." not in p.name)
    if acc_hits:
        rows.append((16, "ACCESSRIGHT", acc_hits[0].read_bytes()))
    rows.append((17, "StgyAndTrigger", blobs["StgyAndTrigger"]))
    for idx, (rname, rblob) in enumerate(recipes):
        rows.append((18 + idx, f"MCGS_RECIPE_{rname}", rblob))
    return [{"iID": i, "strName": n, "lbContext": b} for i, n, b in rows]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--objects", type=Path, default=DEF_OBJECTS)
    ap.add_argument("--converters", type=Path, default=DEF_CONVERTERS)
    ap.add_argument("--seed", type=Path, default=DEF_SEED)
    ap.add_argument("--linguist-template", type=Path,
                    default=DEF_LINGUIST_TEMPLATE)
    ap.add_argument("--work", type=Path, default=DEF_WORK)
    ap.add_argument("--out", type=Path, default=DEF_OUT)
    ap.add_argument("--force", action="store_true",
                    help="overwrite --out if it exists")
    ap.add_argument("--typeinfo-blob",
                    help="TYPEINFO lbContext blob file (default: "
                         "core/typeinfo_336.bin 3.3.6 template; required "
                         "for plugin Recipe/alarm tables to render)")
    ap.add_argument("--no-typeinfo", action="store_true",
                    help="omit TYPEINFO row (plugin tables will not "
                         "render in McgsPro)")
    ap.add_argument("--recipe-blob",
                    help="override MCGS_RECIPE_GR1 editor blob file")
    ap.add_argument("--table-order", choices=["seed", "sample"],
                    default="seed", help="seed = v2 creation order")
    ap.add_argument("--stgy-last-auto", type=int, default=1,
                    help="Stgy last_auto_number (sample next ID = value+1)")
    ap.add_argument("--tpc-size", type=int, default=82)
    ap.add_argument("--comm-ip", default="127.0.0.1")
    ap.add_argument("--replace-missing-plugins", action="store_true",
                    help="thay control plugin 0x503d (AlarmTableView/"
                         "AlarmScrollBar/DrawRecipe) thiếu component "
                         "ActiveX bằng ô ghi chú label 0x5008 cùng "
                         "rect/tên để compile được; dữ liệu Recipe/báo "
                         "lỗi giữ nguyên")
    ap.add_argument("--keep-password-hash", action="store_true",
                    help="keep runtime 32-hex password digest in "
                         "SecurityUser.strPassword (opt-in; editor semantics "
                         "unproven, work dir + .mcp become credential-bearing)")
    args = ap.parse_args()

    if args.out.exists() and not args.force:
        raise SystemExit(f"{args.out} exists; pass --force to overwrite")
    work = ascii_work_dir(args.work)
    if work.exists():
        shutil.rmtree(work)
    (work / "blobs").mkdir(parents=True)
    conv = args.converters
    py = sys.executable

    def obj(suffix):
        return find_object(args.objects, suffix)

    # 1) ObjData (needed by the device converter for variable names)
    run([py, conv / "mcgs-datacentre-to-objdata.py",
         obj("MCGS_DATACENTRE.bin"), work / "blobs/ObjData.bin"])
    # 2) Device + control windows
    run([py, conv / "mcgs-device-convert.py", "device",
         obj("MCGS_DEV.bin"), work / "blobs/ObjData.bin",
         work / "blobs/WndDevice.bin"])
    run([py, conv / "mcgs-device-convert.py", "ctrl",
         obj("MCGS_CTRLDOC.bin"), work / "blobs/WndControl.bin"])
    # 3) User windows 06..46, in runtime order
    win_files = sorted(p for p in args.objects.glob("*MCGS_WND_*.bin")
                       if ".raw." not in p.name)
    if not win_files:
        raise SystemExit("không tìm thấy object cửa sổ MCGS_WND_* nào")
    print(f"windows: {len(win_files)}", flush=True)
    wnd_rows, resolution = [], None
    plugin_replaced = plugin_kept = 0
    for i, wf in enumerate(win_files):
        wid, name, note, _title, words = window_header(wf.read_bytes())
        resolution = resolution or (words[2], words[3])
        out = work / f"blobs/WndUser_{i:03d}.bin"
        cmd = [py, conv / "mcgs-window-convert.py"]
        if args.replace_missing_plugins:
            cmd.append("--replace-plugins")
        cmd += [wf, out]
        stdout = run_capture(cmd)
        m = re.search(r"plugin-replaced: (\d+) plugin-kept: (\d+)", stdout)
        if m:
            plugin_replaced += int(m.group(1))
            plugin_kept += int(m.group(2))
        wnd_rows.append({"iID": wid, "strName": name, "strNote": note,
                         "lbObjects": out.read_bytes(),
                         "iDeleteFlag": 0, "iCompileFlag": 1})
    # Machine-readable summary for mcgs_core's report.
    print(f"MCGS_PLUGIN_REPLACE replaced={plugin_replaced} "
          f"kept={plugin_kept}", flush=True)
    args.resolution = resolution
    # 4) Strategy + triggers
    run([py, conv / "mcgs-strategy-convert.py", obj("MCGS_STGY.bin"),
         work / "strategy", "--objects-dir", args.objects])
    # Trigger row metadata comes from the runtime records (via the
    # converter's own parser).  The runtime/blob trigger_id word is
    # uninitialized garbage for the 3 system triggers (0x4a4d4120) and
    # duplicated (8, 8) for the last two; sample/v2 row iID is
    # strategy_id + 1 for every trigger, so that is the assembly rule.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mcgs_strategy_convert", conv / "mcgs-strategy-convert.py")
    strat = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = strat
    spec.loader.exec_module(strat)
    _hdr, _strategies, triggers = strat.parse_runtime(
        obj("MCGS_STGY.bin").read_bytes(),
        var_names=strat.load_var_names(obj("MCGS_DATACENTRE.bin")
                                       .read_bytes()),
        functions=strat.parse_function_index(
            obj("Script_FunctionIndex.bin").read_bytes()),
        window_names=strat.load_window_names(args.objects))
    trigger_files = sorted((work / "strategy")
                           .glob("Trigger_*_lbContext.bin"))
    if len(trigger_files) != len(triggers):
        raise SystemExit("trigger blob/metadata count mismatch")
    trigger_rows = []
    for tf, trig in zip(trigger_files, triggers):
        f = trig.fields
        trigger_rows.append({"iID": f["strategy_id"] + 1,
                             "lStgyID": f["strategy_id"],
                             "lType": f["trigger_type"],
                             "lbContext": tf.read_bytes(),
                             "strNote": f["note"],
                             "iTemp1": None, "iTemp2": None})
    # 5) Language / security / version
    conv_cmd = [py, conv / "mcgs-language-security-convert.py", args.objects,
                work / "language", "--linguist-template",
                args.linguist_template]
    if args.keep_password_hash:
        conv_cmd.append("--keep-password-hash")
    run(conv_cmd)
    groups = json.loads((work / "language/SecurityGroup.json").read_text(encoding="utf-8"))
    users = json.loads((work / "language/SecurityUser.json").read_text(encoding="utf-8"))
    # Editor stores empty name/password as NULL (v2/sample), not ''.
    group_rows = [{"iID": g["iID"], "strName": g["strName"] or None,
                   "strNote": g["strNote"], "iTemp1": g["iTemp1"],
                   "iTemp2": g["iTemp2"]} for g in groups]
    user_rows = [{"iID": u["iID"], "strName": u["strName"],
                  "strPassword": u["strPassword"] or None,
                  "strNote": u["strNote"] or None, "iTemp1": u["iTemp1"],
                  "iTemp2": u["iTemp2"], "iAccessRight": u["iAccessRight"]}
                 for u in users]
    # 6) Recipe (0, 1 hoặc nhiều bảng Recipe)
    recipes = []
    if args.recipe_blob:
        recipes.append(("GR1", Path(args.recipe_blob).read_bytes()))
    else:
        recipe_files = sorted(p for p in args.objects.glob("*MCGS_RECIPE_*.bin")
                              if ".raw." not in p.name)
        for rf in recipe_files:
            try:
                recipes.append(recipe_editor_blob(rf.read_bytes()))
            except Exception as exc:
                print(f"CẢNH BÁO: bỏ qua recipe '{rf.name}' ({exc}) để tiếp tục khôi phục.")

    seed = json.loads(args.seed.read_text(encoding="utf-8"))
    blobs = {
        "ObjData": (work / "blobs/ObjData.bin").read_bytes(),
        "MCGSVER": (work / "language/MCGSVER.bin").read_bytes(),
        "MCGSLINGUIST": (work / "language/MCGSLINGUIST.bin").read_bytes(),
        "StgyAndTrigger":
            (work / "strategy/System_StgyAndTrigger.bin").read_bytes(),
    }
    rows_by_table = {
        "Alarm": [], "Data": [], "DDEConnection": [],
        "DDEConnectionPoint": [],
        "SecurityGroup": group_rows, "SecurityUser": user_rows,
        "Stgy": [{"iStgyID": 0, "strStgyName": None,
                  "strStgyComment": None,
                  "lbObjects": (work / "strategy/Stgy_lbObjects.bin")
                  .read_bytes(),
                  "iDeleteFlag": None, "iCompileFlag": 1}],
        "System": build_system_rows(args, seed, args.objects, blobs,
                                    recipes),
        "Trigger": trigger_rows,
        "WndControl": [{"iID": 1, "strName": "主控窗口", "strNote": None,
                        "lbObjects": (work / "blobs/WndControl.bin")
                        .read_bytes(),
                        "iDeleteFlag": None, "iCompileFlag": 1}],
        "WndDevice": [{"iWndDevID": 1, "strWndDevName": "设备窗口",
                       "strWndDevComment": None,
                       "lbObjects": (work / "blobs/WndDevice.bin")
                       .read_bytes(),
                       "iDeleteFlag": None, "iCompileFlag": 1}],
        "WndUser": wnd_rows,
    }
    # Autonumber counters: only Stgy differs from max(id); the rest are
    # no-ops in the assembler but document the sample counters.
    last_auto = {"SecurityGroup": 31, "SecurityUser": 7,
                 "Stgy": args.stgy_last_auto, "System": 18, "Trigger": 8,
                 "WndControl": 1, "WndDevice": 1, "WndUser": 53}

    order = SAMPLE_TABLE_ORDER if args.table_order == "sample" \
        else list(seed.keys())
    recovered = {}
    for table in order:
        defn = {"fields": seed[table]["fields"],
                "indexes": seed[table]["indexes"], "rows": []}
        if table in last_auto:
            defn["last_auto_number"] = last_auto[table]
        for ri, row in enumerate(rows_by_table[table]):
            out_row = {}
            for col, value in row.items():
                if isinstance(value, bytes):
                    fn = f"blobs/{table}_{ri:03d}_{col}.bin"
                    (work / fn).write_bytes(value)
                    out_row[col] = {
                        "binary_file": fn,
                        "sha256": hashlib.sha256(value).hexdigest()}
                else:
                    out_row[col] = value
            defn["rows"].append(out_row)
        recovered[table] = defn
        print(f"{table}: {len(defn['rows'])} rows")
    (work / "recovered.json").write_text(
        json.dumps(recovered, ensure_ascii=False, indent=1),
        encoding="utf-8")

    # 7) Assemble fresh Jet4 file (assembler refuses existing output and
    #    verifies every cell/blob by reopening read-only).
    # Stage every path handed to javac/java under the ASCII work dir:
    # the core dir and the user's output dir may contain diacritics,
    # which javac/java filename arguments cannot survive on Windows.
    java_stage = work / "java-stage"
    (java_stage / "jars").mkdir(parents=True, exist_ok=True)
    shutil.copy2(DEF_ASSEMBLER_SRC, java_stage / "McgsJetAssembler.java")
    for jar in DEF_JARS.glob("*.jar"):
        shutil.copy2(jar, java_stage / "jars" / jar.name)
    # Classpath liệt kê tường minh từng jar: wildcard jars\* từng bị
    # nghi là nguyên nhân Java exit 1 trên Windows đóng gói (stderr bị
    # nuốt nên không quan sát trực tiếp được); liệt kê rõ thì chắc chắn.
    sep_cp = ";" if os.name == "nt" else ":"
    jar_files = sorted((java_stage / "jars").glob("*.jar"))
    if not jar_files:
        raise SystemExit(
            f"Không thấy jar nào trong {java_stage / 'jars'} "
            "(gói lõi thiếu jars?)")
    cp = sep_cp.join(str(j) for j in jar_files)
    print("Jars assembler: " + ", ".join(
        f"{j.name} ({j.stat().st_size}B)" for j in jar_files), flush=True)
    # Assembler biên dịch sẵn lúc build exe (khách chỉ cần JRE, không JDK).
    prebuilt = os.environ.get("MCGS_ASSEMBLER_CLASSES")
    if prebuilt and assembler_classes_ok(prebuilt):
        classes_dir = Path(prebuilt)
    else:
        classes_dir = work / "classes"
        run([java_tool("javac"), "-encoding", "UTF-8", "-cp", cp,
             "-d", classes_dir, java_stage / "McgsJetAssembler.java"])
    env = dict(os.environ, LANG="C.UTF-8", PYTHONUTF8="1")
    sep = sep_cp
    require_assembler_classes(classes_dir)
    staged_out = work / "recovered-staged.mcp"
    if staged_out.exists():
        staged_out.unlink()
    run([java_tool("java"), "-Dfile.encoding=UTF-8", "-cp",
         f"{classes_dir}{sep}{cp}", "McgsJetAssembler",
         work / "recovered.json", staged_out], env=env)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.out.exists():
        args.out.unlink()
    shutil.copy2(staged_out, args.out)
    print(f"OK {args.out} size={args.out.stat().st_size} "
          f"sha256={hashlib.sha256(args.out.read_bytes()).hexdigest()}")

    return 0



if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit as exc:
        if isinstance(exc.code, str) and exc.code:
            print(f"[XX] {exc.code}", flush=True)
            raise SystemExit(1)
        raise
    except Exception as exc:  # không để traceback thô lên log khách
        print(f"[XX] Lỗi không mong đợi: {type(exc).__name__}: {exc}",
              flush=True)
        raise SystemExit(1)
