#!/usr/bin/env python3
"""Semantic converters for the remaining MCGS misc control types.

Covers, proven against the supplied McgsPro 3.3.6 sample pair
(runtime objects in mcgs-out/objects vs editor WndUser blobs):

- 0x503d plugin host (8 runtime): AlarmTableView x3, AlarmScrollBar x4,
  DrawRecipe x1.  Generic schema: runtime path
  ``@\\<Name>.drv#<label>[<ver>]`` becomes editor path
  ``@\\ActiveX\\外挂版本构件\\<category>\\<Name>.ui#<label>[<ver>]``;
  the 16-byte runtime field after the control name becomes the editor
  12-byte metadata block ``00 00 + meta[:10]``; runtime font descriptors
  inside the plugin core expand to 69-byte editor font blocks followed by
  ``04 00 00 00``.  Result is byte-identical to the editor blob except the
  uninitialized padding after the GBK face name inside each font block
  (15 bytes per font; zero-filled here, never reproduce editor garbage).
  NOTE (2026-12-29): correct payloads alone do not render -- McgsPro
  also needs the System TYPEINFO class registry row, which has no
  runtime source; rebuild.py inserts the 3.3.6 template
  (core/typeinfo_336.bin) by default.  Without TYPEINFO every plugin
  control shows blank + F4 构件不支持或动态库路径不匹配/数据读取失败
  even with the ActiveX components installed.
  Category folder and link-style are per-plugin properties that are NOT
  derivable from the runtime payload, so they live in PLUGIN_REGISTRY.
  Unknown plugins raise UnsupportedPlugin instead of guessing a path --
  build the registry for a target machine by scanning its
  ``Program\\ActiveX\\**\\*.ui`` tree (folder = category).

- 0x5033 data/history table (5 runtime): byte-exact reconstruction.
  Column list, displayed-column records (width/variable/id/format),
  query texts, two font descriptors and the fixed 194-byte tail all
  parse structurally; runtime texts become editor texts, empty runtime
  string slots become empty editor texts, and the two runtime-only
  zero runs in the trailer (8 bytes + final 4) are dropped.

- 0x5009 bitmap (8 runtime): bitmaps reconstruct to the editor
  schema ``02 00 00 00 + width + height + length + image bytes`` using
  the runtime image verbatim (never re-encoded or upscaled).  The
  runtime image is resized/recompressed to the control rect at compile
  time (8/8 sample images are exactly rect-sized; a full scan of all
  57 runtime objects found no higher-resolution copy anywhere -- the
  16 non-window objects contain no image data at all), so the
  editor's original-resolution image is NOT recoverable; the result is
  semantically the same picture at runtime resolution.  1 sample
  carries blink/visible animation (meta word3 = animation count, then
  shape-style records: type 0x3001 CAniBlink + 20-byte rest, 0x300b
  CAniVisible + 4-byte rest, 0x0a + compiled expression).  Given the
  DATACENTRE variable-name list (``var_names``) the expression is
  decompiled and the animation entries are rebuilt exactly; without
  it (or on an unknown animation type) AnimatedBitmap is raised
  unless allow_animation_loss=True, in which case a plain bitmap is
  emitted and the animation is lost.  Never fall back to carrying the
  runtime payload verbatim inside an editor envelope: that is the
  shape McgsPro rejects as damaged.

Integration: in mcgs-window-convert.py convert_control(), dispatch
0x503d/0x5009/0x5033 to convert_misc() and let UnsupportedMisc propagate
to the caller's per-control report instead of the legacy envelope
fallback.  ``fonts`` is the dict from load_fonts() (id -> (LOGFONT28,
face name)); font ids missing from it raise rather than substituting a
wrong font.

Self-check:  python part_plugin_misc.py --check <objects_dir> <wnduser_dir>
"""
import re
import struct
import sys
from pathlib import Path

_PARTS_DIR = str(Path(__file__).resolve().parent)
if _PARTS_DIR not in sys.path:
    sys.path.insert(0, _PARTS_DIR)

from mcgs_script import (
    DecompileError,
    decompile_expression as _script_decompile_expression,
)
from part_5030_503c import parse_rt_event_dispatches

VERSION_FLOAT = {0x5009: 1.0, 0x5033: 323.1, 0x503d: 1.0}

DEFAULT_FONTS = {
    5: (bytes.fromhex("efffffff000000000000000000000000900100000000008603020122"), "Microsoft YaHei"),
    8: (bytes.fromhex("f2ffffff000000000000000000000000900100000000000003020112"), "Times New Roman"),
    16: (bytes.fromhex("f2ffffff000000000000000000000000900100000000008603020122"), "Microsoft YaHei"),
    17: (bytes.fromhex("f4ffffff000000000000000000000000900100000000008603020122"), "Microsoft YaHei"),
    19: (bytes.fromhex("efffffff000000000000000000000000900100000000000003020112"), "Times New Roman"),
}
FACE_LOCALIZED = {"Microsoft YaHei": "微软雅黑", "SimSun": "宋体",
                  "NSimSun": "新宋体", "SimHei": "黑体",
                  "KaiTi": "楷体", "FangSong": "仿宋",
                  "Microsoft JhengHei": "微軟正黑體"}

# name -> (link_style, category folder under ActiveX\外挂版本构件)
PLUGIN_REGISTRY = {
    "AlarmTableView": (256, "报警浏览动画构件"),
    "AlarmScrollBar": (0, "报警条动画构件"),
    "DrawRecipe": (256, "配方构件"),
    "DrawButtonKeycode": (256, "键盘按钮动画构件"),
    "DrawGif": (0, "GIF"),
    "XYPicture": (0, "XY曲线"),
    "DrawQRcode": (0, "二维码"),
}

PLUGIN_MAX_VERSION = {
    "AlarmScrollBar": "3.31",
    "AlarmTableView": "3.32",
    "DrawRecipe": "3.32",
    "DrawButtonKeycode": "3.34",
    "DrawGif": "3.31",
    "XYPicture": "3.31",
    "DrawQRcode": "3.32",
}
PLUGIN_MAX_CORE_DOUBLE = 3.316184

FONT_DESCRIPTOR = re.compile(
    rb"\x00\x02\x00\x00\x00\x00\x00\x00\x00(....)\x01\x00\x00\x00....", re.S)


def _clamp_plugin_version(plugin, version):
    max_ver = PLUGIN_MAX_VERSION.get(plugin)
    if not max_ver:
        return version
    cur_tuple = tuple(int(x) for x in re.findall(r"\d+", version))
    max_tuple = tuple(int(x) for x in re.findall(r"\d+", max_ver))
    if cur_tuple and max_tuple and cur_tuple > max_tuple:
        return max_ver
    return version


def _clamp_core_version(core):
    if len(core) < 8:
        return core
    ver_d = struct.unpack_from("<d", core, 0)[0]
    if PLUGIN_MAX_CORE_DOUBLE < ver_d < 10.0:
        return struct.pack("<d", PLUGIN_MAX_CORE_DOUBLE) + core[8:]
    return core


def _find_font_descriptors(plugin, core, fonts):
    """Return [(start, end, font_id), ...] for N>=2 or 1-language plugin cores."""
    known_fonts = set(DEFAULT_FONTS) | set((fonts or {}).keys())

    # 1. N == 2 languages (byte-identical to 3.3.6 sample)
    matches = [
        (m.start(), m.end(), struct.unpack("<I", m.group(1))[0])
        for m in FONT_DESCRIPTOR.finditer(core)
    ]
    if matches:
        return matches

    # 2. N >= 3 languages: \x00 <N:u32> (0, f0) (1, f1) ... (N-1, f_{N-1})
    for m in re.finditer(rb"\x00([\x03-\x10]\x00\x00\x00)\x00\x00\x00\x00(....)", core, re.S):
        n_lang = struct.unpack("<I", m.group(1))[0]
        f0 = struct.unpack("<I", m.group(2))[0]
        span = 5 + n_lang * 8
        if f0 not in known_fonts or m.start() + span > len(core):
            continue
        ok = True
        for i in range(n_lang):
            lang_idx = struct.unpack_from("<I", core, m.start() + 5 + i * 8)[0]
            if lang_idx != i:
                ok = False
                break
        if ok:
            res = [(m.start(), m.start() + span, f0)]
            pos = m.start() + span
            for m2 in re.finditer(rb"\x00([\x03-\x10]\x00\x00\x00)\x00\x00\x00\x00(....)", core[pos:], re.S):
                n2 = struct.unpack("<I", m2.group(1))[0]
                f_next = struct.unpack("<I", m2.group(2))[0]
                span2 = 5 + n2 * 8
                if n2 == n_lang and f_next in known_fonts and pos + m2.start() + span2 <= len(core):
                    if all(struct.unpack_from("<I", core, pos + m2.start() + 5 + i * 8)[0] == i for i in range(n2)):
                        res.append((pos + m2.start(), pos + m2.start() + span2, f_next))
            return res

    # 3. N == 1 language (13 bytes: \x00\x01\x00\x00\x00\x00\x00\x00\x00<f0:u32>)
    sig1 = b"\x00\x01\x00\x00\x00\x00\x00\x00\x00"
    if plugin == "AlarmScrollBar" and len(core) >= 41:
        vlen = struct.unpack_from("<I", core, 37)[0]
        off = 41 + vlen + 5
        if off + 13 <= len(core) and core[off:off + 9] == sig1:
            fid = struct.unpack_from("<I", core, off + 9)[0]
            if fid in known_fonts:
                return [(off, off + 13, fid)]
    elif plugin == "AlarmTableView":
        for m in re.finditer(re.escape(sig1) + rb"(....)" + re.escape(sig1) + rb"(....)", core, re.S):
            f1 = struct.unpack("<I", m.group(1))[0]
            f2 = struct.unpack("<I", m.group(2))[0]
            if f1 in known_fonts and f2 in known_fonts:
                s = m.start()
                return [(s, s + 13, f1), (s + 13, s + 26, f2)]
    elif plugin == "DrawRecipe":
        for m in re.finditer(re.escape(sig1) + rb"(....)\x00\x00\x00\x00" + re.escape(sig1) + rb"(....)", core, re.S):
            f1 = struct.unpack("<I", m.group(1))[0]
            f2 = struct.unpack("<I", m.group(2))[0]
            if f1 in known_fonts and f2 in known_fonts:
                s = m.start()
                return [(s, s + 13, f1), (s + 17, s + 30, f2)]
    return []


class UnsupportedMisc(ValueError):
    """Control cannot be reconstructed faithfully; report, do not guess."""


class UnsupportedPlugin(UnsupportedMisc):
    pass


class AnimatedBitmap(UnsupportedMisc):
    pass


def editor_text(value):
    payload = value.encode("utf-16le")
    units = len(payload) // 2
    if units < 0xFF:
        return b"\xff\xfe\xff" + bytes([units]) + payload
    return b"\xff\xfe\xff\xff" + struct.pack("<H", units) + payload


def write_count(n):
    return struct.pack("<H", n) if n < 0xFFFF else b"\xff\xff" + struct.pack("<I", n)


class Cursor:
    def __init__(self, buf, pos=0):
        self.buf, self.pos = buf, pos

    def take(self, n):
        chunk = self.buf[self.pos:self.pos + n]
        if len(chunk) != n:
            raise UnsupportedMisc(f"EOF at {self.pos}, need {n}")
        self.pos += n
        return chunk

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def text(self):
        return self.take(self.u32()).decode("utf-8")


def parse_common_runtime(payload):
    """version u32, style u32, 1 byte, rect+pen+brush (48), anim u16,
    base 2 bytes, name text.  Returns (rect_pen_brush, base, name, cursor)
    with the cursor just past the name."""
    c = Cursor(payload, 9)
    rect_pen_brush = c.take(48)
    c.take(2)  # compiled animation count
    base = c.take(2)
    name = c.text()
    return rect_pen_brush, base, name, c


def envelope(kind, style, rect_pen_brush, base, name, meta16,
             animations=None, tail=None, event_metadata=None):
    """Editor common envelope + 12-byte metadata block.

    style is (style1, style2); style1 & 0x100 means the editor carries
    the 8-zero + empty-text link placeholder before the rect.
    ``animations`` is a list of rebuilt editor animation entries; when
    given, the envelope carries their count + entries + the 4-byte
    runtime tail (payload[57:61]) instead of count 0 + 0000 + base."""
    style1, style2 = style
    out = struct.pack("<f", VERSION_FLOAT[kind])
    out += struct.pack("<2I", style1, style2)
    if style1 & 0x100:
        out += b"\x00" * 8 + editor_text("")
    out += rect_pen_brush
    if animations:
        out += struct.pack("<H", len(animations)) + b"".join(animations)
        out += tail
    else:
        out += struct.pack("<H", 0) + b"\x00\x00" + base
    out += editor_text(name)
    if event_metadata is not None:
        out += event_metadata
    else:
        out += write_count(12) + b"\x00\x00" + meta16[:10]
    return out


def _font(font_id, fonts):
    fonts = fonts or {}
    if font_id in fonts:
        return fonts[font_id]
    if font_id in DEFAULT_FONTS:
        return DEFAULT_FONTS[font_id]
    raise UnsupportedMisc(f"font id {font_id} not in language_font table")


def editor_font_map(font_id, fonts):
    logfont, face = _font(font_id, fonts)
    face = FACE_LOCALIZED.get(face, face)
    return b"\x00" + struct.pack("<2I", 1, 0) + logfont + editor_text(face)


def plugin_font_block(font_id, fonts):
    # 69 bytes: length, zero, count/lang, LOGFONT28, GBK face field of
    # 28 bytes.  Editor leaves uninitialized bytes after the NUL; zero-fill.
    logfont, face = _font(font_id, fonts)
    face_raw = FACE_LOCALIZED.get(face, face).encode("gbk", "replace")[:27]
    return (struct.pack("<I", 0x45) + b"\x00" + struct.pack("<2I", 1, 0)
            + logfont + face_raw.ljust(28, b"\x00"))


# --- 0x503d plugin host ---------------------------------------------------

def parse_plugin_path(path):
    """Plugin path -> (plugin, label, version).

    Two runtime shapes seen in the wild:
    - ``@\\<Name>.drv#<label>[<ver>]`` (khong-upload sample);
    - already-editor ``@\\\\ActiveX\\\\外挂版本构件\\\\<category>\\\\<Name>.ui
      #<label>[<ver>]`` with doubled backslashes (flie backup sample,
      2026-12-29: parser rejected it, fallback broke all 8 plugins and
      F4 reported component unsupported / path mismatch).
    Normalize first: forward slashes and any run of backslashes become
    one backslash, then accept either the .drv runtime form or an
    .ui editor form (plugin name = file stem)."""
    norm = re.sub(r"\\+", r"\\", path.strip().replace("/", "\\"))
    m = re.match(r"@\\(?:.*\\)?([^\\#]+)\.(?:drv|ui)#(.+)\[(.+)\]$", norm)
    if not m:
        raise UnsupportedPlugin(f"unparsable plugin path {path!r}")
    return m.groups()


def convert_plugin(payload, fonts=None, registry=None):
    registry = PLUGIN_REGISTRY if registry is None else registry
    rect_pen_brush, base, name, c = parse_common_runtime(payload)
    meta16 = c.take(16)
    path = c.text()
    plugin, label, version = parse_plugin_path(path)
    if plugin not in registry:
        raise UnsupportedPlugin(
            f"unknown plugin {plugin}#{label}[{version}]: category folder "
            "and link style are not in the runtime payload; add it to the "
            "registry from the target machine's ActiveX tree")
    style1, category = registry[plugin]
    version = _clamp_plugin_version(plugin, version)
    core = _clamp_core_version(c.take(c.u32()))
    if c.pos != len(payload):
        raise UnsupportedPlugin(f"plugin {plugin}: {len(payload) - c.pos} trailing bytes")
    out_core = bytearray()
    pos = 0
    for start, end, font_id in _find_font_descriptors(plugin, core, fonts):
        out_core += core[pos:start]
        out_core += plugin_font_block(font_id, fonts) + b"\x04\x00\x00\x00"
        pos = end
    out_core += core[pos:]
    editor_path = f"@\\ActiveX\\外挂版本构件\\{category}\\{plugin}.ui#{label}[{version}]"
    out = envelope(0x503d, (style1, 0), rect_pen_brush, base, name, meta16)
    out += editor_text(editor_path)
    out += struct.pack("<I", len(out_core)) + bytes(out_core)
    return out


# --- 0x5033 data/history table ---------------------------------------------

def convert_data_table(payload, fonts=None):
    rect_pen_brush, base, name, c = parse_common_runtime(payload)
    meta16 = c.take(16)
    out = envelope(0x5033, (0, 0), rect_pen_brush, base, name, meta16)
    out += b"\x00" * 6
    n = c.u32()
    out += struct.pack("<I", n)
    for _ in range(n):  # all data columns: name + type word
        text, word = c.text(), c.u32()
        out += editor_text(text) + struct.pack("<I", word)
    m = c.u32()
    out += struct.pack("<I", m)
    for _ in range(m):  # displayed columns
        width, flag = c.u32(), c.u32()
        var, var_id = c.text(), c.text()
        zero1, fmt = c.u32(), c.text()
        tail = [c.u32() for _ in range(3)]
        if zero1 or tail[0]:
            raise UnsupportedMisc("0x5033 displayed-column string slot not empty")
        out += struct.pack("<2I", width, flag)
        out += editor_text(var) + editor_text(var_id) + editor_text("")
        out += editor_text(fmt) + editor_text("")
        out += struct.pack("<2I", tail[1], tail[2])
    zero, name2 = c.u32(), c.text()
    gap = c.take(48)
    group = c.text()
    empty = c.take(32)
    if gap != b"\x00" * 48 or empty != b"\x00" * 32:
        raise UnsupportedMisc("0x5033 rest zero blocks differ from schema")
    out += struct.pack("<I", zero) + editor_text(name2) + gap
    out += editor_text(group) + editor_text("") * 8
    bools = [c.u32() for _ in range(7)]
    queries = [c.text() for _ in range(3)]
    word, query4 = c.u32(), c.text()
    words = [c.u32() for _ in range(7)]
    out += struct.pack("<7I", *bools)
    for q in queries:
        out += editor_text(q)
    out += struct.pack("<I", word) + editor_text(query4)
    out += struct.pack("<7I", *words)
    rest = payload[c.pos:]
    if len(rest) == 194:
        # color + 2-lang font descriptor + 2-lang font descriptor + 148-byte trailer
        out += rest[:4]
        for off in (4, 25):
            match = FONT_DESCRIPTOR.match(rest, off)
            if not match:
                raise UnsupportedMisc(f"0x5033 font descriptor missing at tail+{off}")
            font_id = struct.unpack("<I", match.group(1))[0]
            out += editor_font_map(font_id, fonts)
        trailer = rest[46:]
    else:
        # Multi-language (1..8 langs) font descriptors: u8(0) + u32(n) + n*(lang, fid)
        out += rest[:4]
        p = 4
        for _ in range(2):
            if p + 5 > len(rest) or rest[p] != 0:
                raise UnsupportedMisc(f"0x5033 font descriptor missing at tail+{p} (tail={len(rest)}B)")
            n_langs = struct.unpack_from("<I", rest, p + 1)[0]
            if not (1 <= n_langs <= 8) or p + 5 + 8 * n_langs > len(rest):
                raise UnsupportedMisc(f"0x5033 tail is {len(rest)} bytes, schema expects 194")
            font_id = struct.unpack_from("<I", rest, p + 9)[0]
            out += editor_font_map(font_id, fonts)
            p += 5 + 8 * n_langs
        trailer = rest[p:]
        if len(trailer) != 148:
            raise UnsupportedMisc(f"0x5033 trailer is {len(trailer)} bytes (tail={len(rest)}B), expected 148")
    if trailer[-48:-40] != b"\x00" * 8 or trailer[-4:] != b"\x00" * 4:
        raise UnsupportedMisc("0x5033 trailer zero runs differ from schema")
    # drop the 8 runtime-only zeros and the final runtime-only zero word
    out += trailer[:-52] + trailer[-52:-48] + trailer[-40:-4]
    return out


# --- 0x5009 bitmap ----------------------------------------------------------

def _image_dims(data):
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return struct.unpack(">2I", data[16:24])
    if data[:3] == b"\xff\xd8\xff":
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                i += 1
                continue
            marker = data[i + 1]
            seg_len = struct.unpack(">H", data[i + 2:i + 4])[0]
            if marker in (0xC0, 0xC1, 0xC2):
                height, width = struct.unpack(">2H", data[i + 5:i + 9])
                return width, height
            i += 2 + seg_len
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return struct.unpack("<2H", data[6:10])
    if data[:2] == b"BM" and len(data) >= 26:
        return struct.unpack("<2i", data[18:26])
    raise UnsupportedMisc("0x5009 image format not PNG/JPEG/GIF/BMP")


# Animation records preceding a 0x5009 image use the shape schema:
# type u32, 0x0a, compiled-expression length u32, compiled expression,
# then a fixed-size property rest that is identical in the editor.
BITMAP_ANIM_CLASSES = {0x3001: ("CAniBlink", 20), 0x300B: ("CAniVisible", 4)}
_EXPR_HEADER = struct.pack("<5I", 3, 0, 1, 3, 0)
_EXPR_TRAILER = bytes.fromhex("472c0000000001")
_SYSTEM_VARIABLES = {
    -1: "$Year", -2: "$Month", -3: "$Day", -4: "$Hour",
    -5: "$Minute", -6: "$Second", -13: "$username",
}


def _decompile_expression(compiled, var_names, functions=None, window_names=None):
    """Compiled animation expression -> editor source text."""
    if not compiled:
        return ""
    if var_names is None:
        raise AnimatedBitmap("animation expression needs DATACENTRE var names")
    try:
        return _script_decompile_expression(
            compiled, var_names, functions, window_names)
    except DecompileError as exc:
        raise AnimatedBitmap(str(exc)) from exc


def _bitmap_animations(payload, pos, count, var_names,
                       functions=None, window_names=None):
    """Parse ``count`` animation records at ``pos``; return
    (editor entries, pos just past the last record)."""
    entries = []
    for _ in range(count):
        if pos + 9 > len(payload):
            raise AnimatedBitmap("animation record overruns payload")
        anim_type = struct.unpack_from("<I", payload, pos)[0]
        if anim_type == 0x3003:
            if payload[pos + 4] != 0x0A:
                raise AnimatedBitmap(
                    f"CAniClick expr marker {payload[pos + 4]:#x} != 0x0a")
            expr_len = struct.unpack_from("<I", payload, pos + 5)[0]
            compiled = payload[pos + 9:pos + 9 + expr_len]
            if len(compiled) != expr_len:
                raise AnimatedBitmap("CAniClick compiled expression overruns payload")
            c = Cursor(payload, pos + 9 + expr_len)
            n1 = c.u32()
            texts = [c.text() for _ in range(n1)]
            n2 = c.u32()
            ids = [c.u32() for _ in range(n2)]
            n3 = c.u32()
            modes = [c.u32() for _ in range(n3)]
            tail8 = c.take(8)
            expr = _decompile_expression(
                compiled, var_names, functions, window_names)
            entries.append(
                b"\xff\xff\x00\x00" + struct.pack("<H", 9) + b"CAniClick"
                + struct.pack("<f", 1.0) + editor_text(expr)
                + write_count(n1) + b"".join(editor_text(s) for s in texts)
                + write_count(n2) + b"".join(struct.pack("<I", v) for v in ids)
                + write_count(n3) + b"".join(struct.pack("<I", v) for v in modes)
                + tail8
            )
            pos = c.pos
            continue
        if anim_type not in BITMAP_ANIM_CLASSES:
            raise AnimatedBitmap(f"unknown animation type {anim_type:#x}")
        cls, rest_len = BITMAP_ANIM_CLASSES[anim_type]
        if payload[pos + 4] != 0x0A:
            raise AnimatedBitmap(
                f"animation expr marker {payload[pos + 4]:#x} != 0x0a")
        expr_len = struct.unpack_from("<I", payload, pos + 5)[0]
        compiled = payload[pos + 9:pos + 9 + expr_len]
        if len(compiled) != expr_len:
            raise AnimatedBitmap("compiled expression overruns payload")
        rest = payload[pos + 9 + expr_len:pos + 9 + expr_len + rest_len]
        if len(rest) != rest_len:
            raise AnimatedBitmap("animation rest overruns payload")
        expr = _decompile_expression(
            compiled, var_names, functions, window_names)
        entries.append(b"\xff\xff\x00\x00" + struct.pack("<H", len(cls))
                       + cls.encode("ascii") + struct.pack("<f", 1.0)
                       + editor_text(expr) + rest)
        pos += 9 + expr_len + rest_len
    return entries, pos


def convert_bitmap(payload, fonts=None, allow_animation_loss=False,
                   var_names=None, functions=None, window_names=None):
    rect_pen_brush, base, name, c = parse_common_runtime(payload)
    meta16 = c.take(16)
    style_word = struct.unpack_from("<I", payload, 4)[0]
    if style_word == 0:
        style = (0, 0)
    elif style_word == 0x00000100:
        style = (0, 1)
    else:
        raise UnsupportedMisc(f"0x5009 runtime style word {style_word:#x} unknown")
    ev_cnt = struct.unpack_from("<H", meta16, 8)[0]
    image = None
    animations = None
    event_metadata = None
    if ev_cnt > 0:
        ev_flag0 = struct.unpack_from("<I", meta16, 12)[0]
        event_metadata = parse_rt_event_dispatches(
            c, ev_cnt, ev_flag0, var_names, functions, window_names,
            meta8=meta16[:8])
        anim_cnt = c.u32()
        if anim_cnt > 0:
            animations, pos = _bitmap_animations(
                payload, c.pos, anim_cnt, var_names, functions, window_names)
            c.pos = pos
        img_len = c.u32()
        if img_len != len(payload) - c.pos:
            raise AnimatedBitmap(
                f"0x5009 {name}: image length {img_len} != remaining {len(payload) - c.pos}")
        image = c.take(img_len)
    else:
        rest = payload[c.pos:]
        if len(rest) >= 4:
            img_len = struct.unpack_from("<I", rest, 0)[0]
            if img_len == len(rest) - 4:
                image = rest[4:]
        if image is None:
            # Animation records precede the image; meta word3 is their count.
            count = struct.unpack_from("<I", meta16, 12)[0]
            try:
                if not 0 < count < 64:
                    raise AnimatedBitmap(f"animation count {count} implausible")
                animations, pos = _bitmap_animations(
                    payload, c.pos, count, var_names, functions, window_names)
                img_len = struct.unpack_from("<I", payload, pos)[0]
                if img_len != len(payload) - pos - 4:
                    raise AnimatedBitmap("image length prefix mismatch after "
                                         "animation records")
                image = payload[pos + 4:]
            except AnimatedBitmap as exc:
                if not allow_animation_loss:
                    raise AnimatedBitmap(
                        f"0x5009 {name}: cannot rebuild animation ({exc}); "
                        f"plain bitmap would lose it") from exc
                animations = None
                for sig in (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM"):
                    at = rest.find(sig)
                    if at >= 4 and struct.unpack_from("<I", rest, at - 4)[0] == len(rest) - at:
                        image = rest[at:]
                        break
                if image is None:
                    raise UnsupportedMisc(f"0x5009 {name}: image not found in payload")
    width, height = _image_dims(image)
    out = envelope(0x5009, style, rect_pen_brush, base, name, meta16,
                   animations=animations, tail=payload[57:61],
                   event_metadata=event_metadata)
    out += struct.pack("<4I", 2, width, height, len(image)) + image
    return out


def convert_misc(kind, payload, fonts=None, registry=None,
                 allow_animation_loss=False, var_names=None,
                 functions=None, window_names=None):
    if kind == 0x503d:
        return convert_plugin(payload, fonts, registry)
    if kind == 0x5033:
        return convert_data_table(payload, fonts)
    if kind == 0x5009:
        return convert_bitmap(payload, fonts, allow_animation_loss,
                              var_names=var_names, functions=functions,
                              window_names=window_names)
    raise UnsupportedMisc(f"kind {kind:#x} not handled by part_plugin_misc")


# --- self-check against the sample pair -------------------------------------

def _load_main_converter():
    import importlib.util
    path = Path(__file__).resolve().parent.parent / "mcgs-window-convert.py"
    spec = importlib.util.spec_from_file_location("mcgs_window_convert", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(objects_dir, wnduser_dir):
    wc = _load_main_converter()
    fonts = wc.load_fonts(objects_dir)
    var_names = wc.load_context(objects_dir)["variables"] or None
    rt_files = sorted(p for p in Path(objects_dir).glob("*.bin")
                      if ".raw." not in p.name and 6 <= int(p.name[:2]) <= 46)
    stats = {}
    for idx, rf in enumerate(rt_files):
        win = wc.parse_runtime(rf.read_bytes())
        editor, _ = wc.editor_controls(
            (Path(wnduser_dir) / f"{idx:03d}_lbObjects.bin").read_bytes())
        for kind in (0x503d, 0x5009, 0x5033):
            rts = [ctl for ctl in win["controls"] if ctl[0] == kind]
            eds = [ctl[1] for ctl in editor if ctl[0] == kind]
            for j, (_, _, payload) in enumerate(rts):
                entry = stats.setdefault(kind, [0, 0, 0, 0])
                entry[0] += 1
                try:
                    conv = convert_misc(kind, payload, fonts,
                                        var_names=var_names)
                except UnsupportedMisc as exc:
                    print(f"win{idx} {win['name']} {kind:#x}: UNSUPPORTED {exc}")
                    continue
                entry[1] += 1
                if j < len(eds):
                    if conv == eds[j]:
                        entry[2] += 1
                    else:
                        diff = sum(1 for a, b in zip(conv, eds[j]) if a != b)
                        entry[3] += diff
                        print(f"win{idx} {win['name']} {kind:#x}: len "
                              f"{len(conv)} vs editor {len(eds[j])}, "
                              f"{diff} differing bytes in overlap")
                else:
                    print(f"win{idx} {win['name']} {kind:#x}: converted "
                          f"{len(conv)} bytes (editor copy is inside a group)")
    for kind in sorted(stats):
        total, converted, exact, diff = stats[kind]
        print(f"{kind:#06x}: {converted}/{total} semantic, "
              f"{exact} byte-exact vs top-level editor blob, "
              f"{diff} total differing bytes (font garbage / image re-encode)")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--check":
        check(sys.argv[2], sys.argv[3])
    else:
        print(__doc__)
