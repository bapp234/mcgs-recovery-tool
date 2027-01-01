#!/usr/bin/env python3
"""Reverse-convert runtime MCGS_WND_* objects to editor WndUser lbObjects.

Proven on the supplied McgsPro 3.3.6 sample (41 windows):
- Runtime window header/settings/event section and every control record
  boundary parse exactly; each file ends with an 8-byte footer.
- Window settings reconstruct the editor WindowSettings properties exactly
  (runtime word[9]=0 becomes editor 256; all other words identical).
- Shape controls 0x5002/0x5004 reconstruct byte-for-byte.
- Standard buttons (0x5027) and AlarmTableView plugins (0x503d) are
  reconstructed semantically field by field from runtime (caption,
  action arrays, property words, font descriptors resolved through the
  sibling language_font table).  On the 当前报警 window this yields
  byte-identical buttons and trailer; the alarm plugin differs only in
  uninitialized font-face padding bytes.  Carrying runtime content over
  verbatim (the previous approach) made McgsPro report a damaged
  project / invalid parameter.
- Animation expressions, font LOGFONT records and metadata are
  reconstructed from runtime: expressions decompile from bytecode +
  DATACENTRE variable ids (system variables such as $username and
  system-function calls included; 859/859 editor animation/event
  entries in the sample), LOGFONTs resolve through the sibling
  language_font table, and metadata derives from the runtime meta16.
  Genuinely editor-only leftovers are the window password blob (empty
  in 29/41 editor windows, identical 00 34 in the other 12, no runtime
  trace; emitted empty), group (0x503a) nesting (runtime flattens
  children), original-resolution images, and a few schema defaults
  documented in the part modules (button confirm time, font-map entry
  counts, VECT thumbnails).  --check reports the exact
  per-window/per-control differences.

Group nesting was re-investigated against all 41 windows (37 editor
groups, 479 children) and is NOT recoverable safely from runtime:
no 0x503a record, parent id, group name or boundary marker exists in
the runtime objects (see part_shape_group docstring for the quantified
evidence, including the tail-byte candidate and heuristic ceiling).
Output therefore stays flat, and --check additionally verifies the
flat output recursively against the editor tree: depth-first order
(kind + name), absolute rect of every control (editor child rects
denormalised), and payload identity with the rect bytes masked, so
action/animation bytes are compared for every same-length control.

Usage:
  python mcgs-window-convert.py [--replace-plugins] <runtime.bin> <out_lbObjects.bin>
  python mcgs-window-convert.py --check <objects_dir> <wnduser_dir>

--replace-plugins: plugin controls (0x503d, e.g. AlarmTableView /
AlarmScrollBar / DrawRecipe) whose ActiveX component is missing on the
target machine are emitted as plain label controls (0x5008) with the
same rect and name and a Vietnamese note saying which table/component
is missing, so the project compiles (F7) without the component.  The
label payload is synthesised as a runtime 0x5008 payload borrowed from
a plain donor label (anim_count=0, no event) in the same window --
falling back to a donor from another window of the same project when
the window has no label at all (the alarm/recipe windows in the
sample) -- then rebuilt through rebuild_5008.  Recipe/alarm data in
the project is untouched; re-running without the flag after installing
the ActiveX component restores the real tables.  A plugin with no
donor anywhere is kept as-is and reported in stats.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "mcgs-parts"))
from mcgs_script import load_window_names, parse_function_index
from part_5008 import rebuild_5008
from part_5025_502a import rebuild_5025, rebuild_502a
from part_5030_503c import rebuild_5030, rebuild_503c
from part_dashboard import (
    rebuild_5026,
    rebuild_5029,
    rebuild_502d,
    rebuild_502e,
    rebuild_5031,
    rebuild_5032,
)
from part_button import rebuild_button, rebuild_5028
from part_plugin_misc import convert_misc
from part_shape_group import (SHAPE_KINDS, convert_shape, convert_symbol_5039,
                              denormalize_rect, flatten_editor_controls,
                              load_var_names)

DOC_PREFIX = (b"\x00\x00\x00\x00\xcd\xcc\xcc\xcc\xcc\x1c\xc8\x40"
              b"\xff\xfe\xff\x1f" + "MCGS-SET DOCUMENT;VERSION 01.00".encode("utf-16le"))
VERSION_FLOAT = {0x5002: 1.0, 0x5004: 1.0, 0x5008: 321.1, 0x5009: 1.0,
                 0x5025: 325.1, 0x5027: 317.1, 0x5028: 325.111,
                 0x502a: 325.111, 0x5033: 323.1, 0x503d: 1.0}
LINK_STYLE_TYPES = {0x5025, 0x5027, 0x5028, 0x503d}


def editor_text(value):
    payload = value.encode("utf-16le")
    units = len(payload) // 2
    if units < 0xFF:
        return b"\xff\xfe\xff" + bytes([units]) + payload
    return b"\xff\xfe\xff\xff" + struct.pack("<H", units) + payload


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


def _validate_window_event_tail(data, start):
    """Verify data[start:] is <ev_cnt u32> + ev_cnt CEventDispatch blocks + 4B footer."""
    if start + 8 >= len(data):
        return False
    ev_cnt = struct.unpack_from("<I", data, start)[0]
    if not (1 <= ev_cnt <= 32):
        return False
    pos = start + 4
    try:
        for _ in range(ev_cnt):
            pos += 4  # ev_flag
            nlen = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            if nlen == 0 or nlen > 64 or pos + nlen > len(data):
                return False
            ev_name = data[pos:pos + nlen].decode("utf-8")
            if not all(ch.isprintable() for ch in ev_name):
                return False
            pos += nlen
            pos += 12  # ev_id, z0, neg1
            clen = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            if clen < 4 or pos + clen > len(data) or data[pos:pos + 4] != b"\x00\x00\x00\x00":
                return False
            pos += clen
            n1 = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            if n1 > 256:
                return False
            for _ in range(n1):
                slen = struct.unpack_from("<I", data, pos)[0]
                pos += 4
                if slen > 256 or pos + slen > len(data):
                    return False
                pos += slen
            n2 = struct.unpack_from("<I", data, pos)[0]
            pos += 4 + 4 * n2
            n3 = struct.unpack_from("<I", data, pos)[0]
            pos += 4 + 4 * n3
            if n2 > 256 or n3 > 256 or pos > len(data):
                return False
    except (struct.error, UnicodeDecodeError):
        return False
    return pos == len(data) - 4


def parse_runtime(data):
    c = Cursor(data)
    wid = c.u32()
    name, note, title = c.text(), c.text(), c.text()
    words = [c.u32() for _ in range(17)]
    event_start = c.pos
    # Event section ends with: 01 <control_count u32> then first control.
    # Pass 1 (strict, unchanged): standard 8-byte zero-event footer.
    pos = count = None
    win_events_rt = None
    for i in range(event_start, len(data) - 9):
        if data[i] != 1:
            continue
        cnt = struct.unpack_from("<I", data, i + 1)[0]
        if cnt == 0:
            if i + 5 == len(data) - 8:
                pos, count = i + 5, 0
                break
            continue
        if 0 < cnt < 10000 and 0x5000 <= struct.unpack_from("<I", data, i + 5)[0] < 0x5100:
            p = i + 5
            ok = True
            for _ in range(cnt):
                if p + 8 > len(data):
                    ok = False
                    break
                k, code = struct.unpack_from("<2I", data, p)
                if not 0x5000 <= k < 0x5100:
                    ok = False
                    break
                reclen = (code + 15) // 2 if code & 1 else ((code & 0xFFFF) + 12) // 2
                p += reclen
            if ok and p == len(data) - 8:
                pos, count = i + 5, cnt
                break
    # Pass 2 (only when Pass 1 misses): window-level CEventDispatch tail (KeyDown/KeyUp).
    if pos is None:
        for i in range(event_start, len(data) - 9):
            if data[i] != 1:
                continue
            cnt = struct.unpack_from("<I", data, i + 1)[0]
            if cnt == 0:
                if _validate_window_event_tail(data, i + 5):
                    pos, count = i + 5, 0
                    win_events_rt = data[i + 5:-4]
                    break
                continue
            if 0 < cnt < 10000 and 0x5000 <= struct.unpack_from("<I", data, i + 5)[0] < 0x5100:
                p = i + 5
                ok = True
                for _ in range(cnt):
                    if p + 8 > len(data):
                        ok = False
                        break
                    k, code = struct.unpack_from("<2I", data, p)
                    if not 0x5000 <= k < 0x5100:
                        ok = False
                        break
                    reclen = (code + 15) // 2 if code & 1 else ((code & 0xFFFF) + 12) // 2
                    p += reclen
                if ok and _validate_window_event_tail(data, p):
                    pos, count = i + 5, cnt
                    win_events_rt = data[p:-4]
                    break
    if pos is None:
        raise ValueError("control count marker not found")
    event = data[event_start:pos]
    controls = []
    for _ in range(count):
        kind, code = struct.unpack_from("<2I", data, pos)
        if not 0x5000 <= kind < 0x5100:
            raise ValueError(f"bad control type {kind:#x} at {pos}")
        # code = 2*payload_len+1 (version u32 in payload), or
        # code = (version<<16)|(2*payload_len) for 0x5002/0x5004.
        reclen = (code + 15) // 2 if code & 1 else ((code & 0xFFFF) + 12) // 2
        controls.append((kind, code, data[pos + 8:pos + reclen]))
        pos += reclen
    if win_events_rt is not None:
        footer = b"\x00\x00\x00\x00" + data[-4:]
    else:
        footer = data[pos:]
        if len(footer) != 8:
            raise ValueError(f"expected 8-byte footer, got {len(footer)}")
    return dict(id=wid, name=name, note=note, title=title, words=words,
                event=event, controls=controls, footer=footer,
                win_events_rt=win_events_rt)


def parse_event(event):
    """Runtime event section -> (script1, script2, period, script3, rest)."""
    c = Cursor(event)
    s1, s2 = c.text(), c.text()
    period = c.u32()
    s3 = c.text()
    rest = event[c.pos:]
    return s1, s2, period, s3, rest


def build_trailer(win, ctx=None):
    words = list(win["words"])
    words[9] = 256  # proven: runtime 0 -> editor 256 in all 41 windows
    props = [(3, win["id"]), (8, win["name"]), (8, win["note"]), (8, win["title"])]
    props += [(3, w) for w in words]
    core = struct.pack("<H", len(props))
    for vt, value in props:
        core += struct.pack("<H", vt)
        if vt == 8:
            raw = value.encode("utf-16le")
            core += struct.pack("<I", len(raw)) + raw
        else:
            core += struct.pack("<i", value)
    s1, s2, period, s3, rest = parse_event(win["event"])
    segments = []
    pos = 0
    for _ in range(3):
        if pos + 17 > len(rest):
            raise ValueError("compiled window-script segment truncated")
        seg_len = struct.unpack_from("<I", rest, pos)[0] + 4
        seg = rest[pos:pos + seg_len]
        if (len(seg) != seg_len or seg_len < 17
                or seg[4:12] != b"\x00" * 8 or seg[-1] != 1):
            raise ValueError("compiled window-script segment malformed")
        segments.append(seg[:4] + seg[6:])
        pos += seg_len
    rest = b"".join(segments) + rest[pos:]
    if (len(rest) >= 5 and rest[-5] == 1
            and struct.unpack_from("<I", rest, len(rest) - 4)[0]
            == len(win["controls"])):
        rest = rest[:-5] + b"\x01\x04\x00\x00\x00"
    ev_bytes = b"\x00\x00"
    win_events_rt = win.get("win_events_rt")
    if win_events_rt:
        from part_5030_503c import parse_rt_event_array, _Cursor as _EvCursor
        ec = _EvCursor(win_events_rt, 0)
        ev_cnt = ec.u32()
        ev_flag0 = ec.u32()
        ctx = ctx or {}
        ev_bytes = parse_rt_event_array(
            ec, ev_cnt, ev_flag0,
            variables=ctx.get("variables"),
            functions=ctx.get("functions"),
            window_names=ctx.get("window_names"),
        )
    tail = (editor_text(s1) + editor_text(s2) + struct.pack("<I", period)
            + editor_text(s3) + b"\x00" * 12
            + editor_text("") * 3 + rest
            + ev_bytes + b"\x06\x00" + win["footer"][4:]
            + b"\x00" * 4)
    core += tail
    # Second trailer blob ("password"): editor stores either nothing
    # (29/41 sample windows) or the identical 2 bytes 00 34 (12/41).
    # No runtime field predicts which: all 17 header words, the footer,
    # period, scripts and control mix occur with both values, and the
    # runtime file is fully accounted for without it (header + event +
    # controls + 8-byte footer), so it carries no runtime-enforced
    # password.  Emit empty, the form the editor itself writes for the
    # majority; inventing 00 34 could set an unknown password instead.
    return struct.pack("<2I", len(core), 0) + core


def split_common(kind, code, payload):
    """Return (rect_pen_brush, name, content) from a runtime control."""
    if kind in (0x5002, 0x5004):
        # version u16 lives in code high half; payload: style,flag,rect...
        body = payload
        rect_at = 7
    else:
        body = payload[4:]  # drop version code u32
        rect_at = 5
    rect_pen_brush = body[rect_at:rect_at + 16 + 18 + 14]
    rest = body[rect_at + 48:]
    # rest = common tail (5-6 bytes) + name text + content.
    for tail_len in (6, 5, 4, 7, 8):
        if tail_len + 4 <= len(rest):
            n = struct.unpack_from("<I", rest, tail_len)[0]
            if 0 < n <= 64 and tail_len + 4 + n <= len(rest):
                try:
                    name = rest[tail_len + 4:tail_len + 4 + n].decode("utf-8")
                except UnicodeDecodeError:
                    continue
                return rect_pen_brush, name, rest[tail_len + 4 + n:], rest[:tail_len]
    raise ValueError(f"control name not found type={kind:#x}")


# --- Semantic reconstruction for 0x5027 button and 0x503d AlarmTableView ---
# Runtime payloads for these types are not compiled blobs: they carry the
# full semantic field set (caption, action arrays, property words, font
# descriptors referencing language_font ids).  The old converter carried
# that runtime content over verbatim inside an editor envelope, which
# McgsPro rejects ("project damaged" / invalid parameter).  Rebuild the
# editor payload field by field instead, using default-template values
# only for editor-only fields (picture placeholder, metadata shell).

DEFAULT_FONTS = {  # id -> (LOGFONT28, face name); fallback if no font table
    5: (bytes.fromhex("efffffff000000000000000000000000900100000000008603020122"), "Microsoft YaHei"),
    8: (bytes.fromhex("f2ffffff000000000000000000000000900100000000000003020112"), "Times New Roman"),
    16: (bytes.fromhex("f2ffffff000000000000000000000000900100000000008603020122"), "Microsoft YaHei"),
    17: (bytes.fromhex("f4ffffff000000000000000000000000900100000000008603020122"), "Microsoft YaHei"),
    19: (bytes.fromhex("efffffff000000000000000000000000900100000000000003020112"), "Times New Roman"),
}


def load_fonts(objects_dir):
    fonts = dict(DEFAULT_FONTS)
    if objects_dir:
        for path in Path(objects_dir).glob("*language_font.bin"):
            if ".raw." in path.name:
                continue
            data = path.read_bytes()
            count = struct.unpack_from("<I", data, 0)[0]
            for i in range(count):
                rec = data[4 + i * 64:4 + (i + 1) * 64]
                if len(rec) < 64:
                    break
                fid = struct.unpack_from("<I", rec, 0)[0]
                face = rec[32:].split(b"\x00")[0].decode("ascii", "replace")
                fonts[fid] = (rec[4:32], face)
    return fonts


FACE_LOCALIZED = {"Microsoft YaHei": "微软雅黑", "SimSun": "宋体",
                  "NSimSun": "新宋体", "SimHei": "黑体",
                  "KaiTi": "楷体", "FangSong": "仿宋",
                  "Microsoft JhengHei": "微軟正黑體"}


def editor_font_map(font_id, fonts):
    logfont, face = fonts.get(font_id, DEFAULT_FONTS[16])
    face = FACE_LOCALIZED.get(face, face)
    return b"\x00" + struct.pack("<2I", 1, 0) + logfont + editor_text(face)


def plugin_font_block(font_id, fonts):
    # Editor plugin font block is 69 bytes: length u32, a zero byte,
    # count/lang u32s, 28-byte LOGFONT, then a 28-byte GBK face field
    # (bytes after the NUL are uninitialized in editor output; zero-fill).
    # A 04 00 00 00 separator follows each block in the plugin core.
    logfont, face = fonts.get(font_id, DEFAULT_FONTS[17])
    face_raw = FACE_LOCALIZED.get(face, face).encode("gbk", "replace")[:27].ljust(28, b"\x00")
    return struct.pack("<I", 0x45) + b"\x00" + struct.pack("<2I", 1, 0) + logfont + face_raw


def write_count(n):
    return struct.pack("<H", n) if n < 0xFFFF else b"\xff\xff" + struct.pack("<I", n)


def byte_array(raw):
    return write_count(len(raw)) + raw


def int_array(values):
    return write_count(len(values)) + b"".join(struct.pack("<I", v) for v in values)


def text_array(values):
    return write_count(len(values)) + b"".join(editor_text(v) for v in values)


def parse_common_runtime(payload):
    """version u32, style u32, rect+pen+brush (48), anim/base u16, name."""
    c = Cursor(payload, 9)
    rect_pen_brush = c.take(48)
    c.take(2)  # animation count
    base = c.take(2)
    name = c.text()
    return rect_pen_brush, base, name, c


def common_prefix(kind, rect_pen_brush, base):
    out = struct.pack("<f", VERSION_FLOAT.get(kind, 1.0))
    out += struct.pack("<2I", 256, 0) + b"\x00" * 8 + editor_text("")
    out += rect_pen_brush
    if kind == 0x503d:
        out += struct.pack("<H", 0) + b"\x00\x00" + base
    else:
        out += struct.pack("<H", 0) + b"\x00\x00" + base
    return out


def parse_font_descriptor(c):
    count = c.u32()
    pairs = [(c.u32(), c.u32()) for _ in range(count)]
    return pairs[0][1] if pairs else 16


def convert_button(payload, fonts):
    rect_pen_brush, base, name, c = parse_common_runtime(payload)
    c.take(16)  # metadata placeholder zeros in runtime
    caption_words = [c.u32(), c.u32()]
    caption = c.text()
    alignment = [c.u32(), c.u32()]
    picture_flag = c.u32()
    c.take(1)  # separator before font descriptor
    font_id = parse_font_descriptor(c)
    action_words = [c.u32(), c.u32()]
    enabled = c.text()
    invert = c.u32()
    script = c.text()
    compiled = c.take(c.u32())
    safety = c.take(4)
    n = c.u32(); action_texts = [c.text() for _ in range(n)]
    n = c.u32(); action_ids = [c.u32() for _ in range(n)]
    n = c.u32(); action_modes = [c.u32() for _ in range(n)]
    c.u32()  # runtime metadata length
    words = [c.u32() for _ in range(18)]
    props_caption = c.text()
    props_picture_flag = c.take(1)[0]
    props_font_id = parse_font_descriptor(c)
    props_action_words = [c.u32(), c.u32()]
    down, up = c.text(), c.text()
    params = [c.u32() for _ in range(5)]
    arrays = []
    for strings in (False, True, False, True, False, False):
        n = c.u32()
        arrays.append([c.text() if strings else c.u32() for _ in range(n)])
    press, preserved = c.text(), c.text()
    if c.pos > len(payload):
        raise ValueError("button runtime overrun")
    if picture_flag or props_picture_flag or words[16]:
        raise ValueError("button picture not supported")
    font = editor_font_map(font_id, fonts)
    props_font = editor_font_map(props_font_id, fonts)
    props = struct.pack("<18I", *words) + editor_text(props_caption) + props_font
    props += struct.pack("<2I", *props_action_words)
    props += editor_text(down) + editor_text(up)
    props += struct.pack("<5I", *params)
    for strings, values in zip((False, True, False, True, False, False), arrays):
        props += text_array(values) if strings else int_array(values)
    props += editor_text(press) + editor_text(preserved)
    props += byte_array(b"") * 3
    metadata = write_count(0) + b"\x00" * 8 + byte_array(byte_array(props) + byte_array(b""))
    out = common_prefix(0x5027, rect_pen_brush, base)
    out += editor_text(name) + byte_array(metadata) + byte_array(b"")
    out += text_array(action_texts) + int_array(action_ids) + int_array(action_modes)
    out += struct.pack("<2I", *caption_words) + editor_text(caption)
    out += struct.pack("<2I", *alignment)
    out += struct.pack("<3I", 3, 0, 0)  # default no-picture placeholder
    out += font
    out += struct.pack("<2I", *action_words)
    out += editor_text(enabled) + struct.pack("<I", invert)
    out += editor_text(script) + byte_array(compiled)
    hold = struct.unpack_from("<H", safety, 1)[0]
    confirm = 50
    out += bytes([safety[0]]) + struct.pack("<2H", hold, confirm) + bytes([safety[3]])
    return out


ALARM_TABLE_PATH = "@\\ActiveX\\外挂版本构件\\报警浏览动画构件\\AlarmTableView.ui#报警浏览[3.32]"


def convert_alarm_table(payload, fonts):
    rect_pen_brush, base, name, c = parse_common_runtime(payload)
    c.take(16)
    path = c.text()
    if "AlarmTableView" not in path:
        raise ValueError(f"unsupported plugin {path}")
    core = c.take(c.u32())
    # Expand the two runtime font descriptors (00 + count/lang/id pairs)
    # into editor 69-byte font blocks, each followed by 04 00 00 00.
    import re
    pattern = re.compile(rb"\x00\x02\x00\x00\x00\x00\x00\x00\x00(....)\x01\x00\x00\x00....", re.S)
    matches = list(pattern.finditer(core))
    if len(matches) != 2:
        raise ValueError(f"alarm font descriptors found: {len(matches)}")
    out_core = bytearray()
    pos = 0
    for m in matches:
        font_id = struct.unpack("<I", m.group(1))[0]
        out_core += core[pos:m.start()] + plugin_font_block(font_id, fonts)
        out_core += b"\x04\x00\x00\x00"
        pos = m.end()
    out_core += core[pos:]
    out = common_prefix(0x503d, rect_pen_brush, base)
    out += editor_text(name) + write_count(12) + b"\x00" * 12
    out += editor_text(ALARM_TABLE_PATH)
    out += struct.pack("<I", len(out_core)) + bytes(out_core)
    return out


# --- Replace missing-component plugins (0x503d) with note labels (0x5008) ---
# The standard data table (0x5033) is NOT a substitute: it binds a
# different archive group and would show wrong data.  A plain label is
# a standard control, so the project compiles without the ActiveX
# component; the note tells the user what table was there and how to
# get it back (install the component, re-run without replacement).

PLUGIN_NOTES = {
    "AlarmTableView":
        "BẢNG BÁO LỖI (AlarmTableView): thiếu component ActiveX "
        "AlarmTableView nên bảng thật không hiện. Dữ liệu báo lỗi vẫn "
        "còn trong project. Cài component ActiveX rồi chạy lại khôi "
        "phục KHÔNG chọn thay thế để lấy bảng thật.",
    "AlarmScrollBar":
        "THANH BÁO LỖI (AlarmScrollBar): thiếu component ActiveX "
        "AlarmScrollBar nên thanh báo lỗi thật không hiện. Dữ liệu báo "
        "lỗi vẫn còn trong project. Cài component ActiveX rồi chạy lại "
        "khôi phục KHÔNG chọn thay thế để lấy thanh thật.",
    "DrawRecipe":
        "BẢNG RECIPE / CÔNG THỨC (DrawRecipe): thiếu component ActiveX "
        "DrawRecipe nên bảng thật không hiện. Dữ liệu Recipe vẫn còn "
        "trong project. Cài component ActiveX rồi chạy lại khôi phục "
        "KHÔNG chọn thay thế để lấy bảng thật.",
}


def plugin_note(plugin):
    return PLUGIN_NOTES.get(
        plugin,
        f"BẢNG PLUGIN ({plugin}): thiếu component ActiveX {plugin} nên "
        "bảng thật không hiện. Dữ liệu vẫn còn trong project. Cài "
        "component ActiveX rồi chạy lại khôi phục KHÔNG chọn thay thế "
        "để lấy bảng thật.")


def parse_plain_label(payload):
    """Parse a runtime 0x5008 payload; return donor fields or None.

    Plain = not the linked variant, anim_count=0 and no CEventDispatch
    section, and the whole payload parses to schema (see part_5008).
    """
    try:
        version_flags, style = struct.unpack_from("<2I", payload, 0)
        if version_flags & 0xFF000000:
            return None
        c = Cursor(payload, 9)
        c.take(48)                    # rect + pen + brush
        base = c.take(4)
        c.text()                      # name
        metadata = c.take(16)
        if struct.unpack_from("<I", metadata, 12)[0] != 0:
            return None               # has animations (or event variant)
        if metadata[8:10] == b"\x01\x00":
            return None               # event-dispatch variant
        c.text()                      # label1
        colour = c.take(4)
        alignment = c.take(3)
        font_pairs = []
        for _ in range(c.u32()):
            language = c.u32()
            font_pairs.append((language, c.u32()))
        fixed = c.take(38)
        props = c.take(c.u32())
        if c.pos != len(payload):
            return None
        pc = Cursor(props)
        props_head = pc.take(28)
        pc.text()                     # label2
        props_tail = pc.take(24)
        if pc.pos != len(props):
            return None
    except Exception:
        return None
    return {"version_flags": version_flags, "style": style,
            "flag": payload[8], "base": base, "metadata": metadata,
            "colour": colour, "alignment": alignment,
            "font_pairs": font_pairs, "fixed": fixed,
            "props_head": props_head, "props_tail": props_tail}


def find_label_donor(controls):
    """Best plain-label donor among runtime controls, or None.

    Prefer an all-zero metadata block (cleanest editor metadata) and
    style 0; first match wins otherwise.
    """
    best = None
    for kind, _code, payload in controls:
        if kind != 0x5008:
            continue
        donor = parse_plain_label(payload)
        if donor is None:
            continue
        score = (donor["metadata"] != b"\x00" * 16, donor["style"] != 0)
        if best is None or score < best[0]:
            best = (score, donor)
            if score == (False, False):
                break
    return best[1] if best else None


def runtime_text(value):
    raw = value.encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


def replace_plugin_with_label(payload, donor, fonts, variables):
    """Runtime 0x503d payload -> (editor 0x5008 payload, plugin, name).

    Synthesises a runtime label payload: rect_pen_brush and name from
    the plugin, fixed tail/font/alignment/base from the donor, label1
    = the Vietnamese note, label2 cleared so no donor text shows, and
    red text (COLORREF ff000000, a colour the sample labels use) so
    the note stays visible on the plugin's light-grey brush -- some
    donors carry white text that would vanish on it.
    """
    import re
    rect_pen_brush, _base, name, c = parse_common_runtime(payload)
    c.take(16)                        # metadata
    path = c.text()
    m = re.match(r"@\\(.+)\.drv#", path)
    plugin = m.group(1) if m else path
    synth = struct.pack("<2I", donor["version_flags"], donor["style"])
    synth += bytes([donor["flag"]]) + rect_pen_brush + donor["base"]
    synth += runtime_text(name)
    synth += donor["metadata"][:12] + struct.pack("<I", 0)
    synth += runtime_text(plugin_note(plugin))
    synth += b"\xff\x00\x00\x00" + donor["alignment"]
    synth += struct.pack("<I", len(donor["font_pairs"]))
    for language, font_id in donor["font_pairs"]:
        synth += struct.pack("<2I", language, font_id)
    synth += donor["fixed"]
    props = donor["props_head"] + runtime_text("") + donor["props_tail"]
    synth += struct.pack("<I", len(props)) + props
    editor = rebuild_5008(synth, {"fonts": fonts, "variables": variables})
    return editor, plugin, name


def load_pictures(objects_dir):
    """Load runtime MCGS_PICTURE_DATA_*.bin blobs keyed by picture name."""
    pics = {}
    if not objects_dir:
        return pics
    for p in sorted(Path(objects_dir).glob("*MCGS_PICTURE_DATA_*.bin")):
        if ".raw." in p.name:
            continue
        try:
            raw = p.read_bytes()
            nlen = struct.unpack_from("<I", raw, 0)[0]
            name = raw[4:4 + nlen].decode("utf-8")
            blen = struct.unpack_from("<I", raw, 4 + nlen)[0]
            pics[name] = raw[8 + nlen:8 + nlen + blen]
        except Exception:
            continue
    return pics


def load_context(objects_dir, replace_plugins=False):
    """Fonts + DATACENTRE variable names from sibling runtime objects.

    With replace_plugins, also harvest a fallback plain-label donor
    from the sibling windows: windows holding only a plugin table
    (alarm/recipe) may contain no label of their own, and their font
    ids still resolve through this project's language_font table.
    """
    fonts = load_fonts(objects_dir)
    variables = []
    for p in sorted(Path(objects_dir).glob("*MCGS_DATACENTRE.bin")):
        if ".raw." not in p.name:
            try:
                variables = load_var_names(p.read_bytes())
            except Exception:
                variables = []
            break
    functions = None
    if objects_dir:
        for p in sorted(Path(objects_dir).glob("*Script_FunctionIndex.bin")):
            if ".raw." not in p.name:
                try:
                    functions = parse_function_index(p.read_bytes())
                except Exception:
                    functions = None
                break
    ctx = {"fonts": fonts, "variables": variables,
           "functions": functions,
           "window_names": load_window_names(objects_dir) if objects_dir else {},
           "pictures": load_pictures(objects_dir),
           "replace_plugins": replace_plugins}
    if replace_plugins and objects_dir:
        for p in sorted(Path(objects_dir).glob("*MCGS_WND_*.bin")):
            if ".raw." in p.name:
                continue
            try:
                donor = find_label_donor(
                    parse_runtime(p.read_bytes())["controls"])
            except Exception:
                continue
            if donor is not None:
                ctx["fallback_donor"] = donor
                break
    return ctx


def convert_control(kind, code, payload, fonts=None, ctx=None, stats=None):
    ctx = ctx or {}
    fonts = fonts or ctx.get("fonts") or DEFAULT_FONTS
    variables = ctx.get("variables") or []
    try:
        if kind == 0x5008:
            return rebuild_5008(payload, {"fonts": fonts, "variables": variables,
                                          "functions": ctx.get("functions"),
                                          "window_names": ctx.get("window_names")})
        if kind in SHAPE_KINDS:
            return convert_shape(kind, code, payload, variables,
                                 functions=ctx.get("functions"),
                                 window_names=ctx.get("window_names"))
        if kind == 0x5039:
            return convert_symbol_5039(
                payload, variables,
                lambda ck, cc, cp: convert_control(ck, cc, cp, fonts, ctx, stats),
                functions=ctx.get("functions"),
                window_names=ctx.get("window_names"))
        if kind == 0x5025:
            return rebuild_5025(payload, fonts, variables or None,
                                ctx.get("functions"), ctx.get("window_names"))
        if kind == 0x5026:
            return rebuild_5026(payload, ctx)
        if kind == 0x502a:
            return rebuild_502a(payload, fonts)
        if kind == 0x5027:
            return rebuild_button(payload, fonts, ctx.get("pictures"),
                                  variables or None,
                                  ctx.get("functions"), ctx.get("window_names"))
        if kind == 0x5028:
            return rebuild_5028(payload, fonts, variables or None,
                                ctx.get("functions"), ctx.get("window_names"))
        if kind == 0x5029:
            return rebuild_5029(payload, ctx)
        if kind == 0x502d:
            return rebuild_502d(payload, ctx)
        if kind == 0x502e:
            return rebuild_502e(payload, ctx)
        if kind == 0x5030:
            return rebuild_5030(payload, ctx)
        if kind == 0x5031:
            return rebuild_5031(payload, ctx)
        if kind == 0x5032:
            return rebuild_5032(payload, ctx)
        if kind == 0x503c:
            return rebuild_503c(payload, ctx)
        if kind in (0x5009, 0x5033, 0x503d):
            return convert_misc(kind, payload, fonts,
                                allow_animation_loss=True,
                                var_names=variables or None,
                                functions=ctx.get("functions"),
                                window_names=ctx.get("window_names"))
        raise ValueError(f"unsupported control type={kind:#x}")
    except Exception as exc:
        if stats is not None:
            stats.append((kind, repr(exc)))
        # Không ghi envelope thô cho control chưa hỗ trợ / lỗi định dạng vì
        # sai cấu trúc nhị phân sẽ làm McgsPro 3.3.6 crash ngay khi mở file.
        # Đẩy lỗi ra ngoài để convert() bỏ qua mềm riêng control lỗi.
        if kind not in (0x5002, 0x5004):
            raise
        # fall through to legacy envelope conversion (only simple shapes)
    rect_pen_brush, name, content, tail = split_common(kind, code, payload)
    style = 256 if kind in LINK_STYLE_TYPES else 0
    out = struct.pack("<f", VERSION_FLOAT.get(kind, 1.0))
    out += struct.pack("<2I", style, 0)
    if style & 0x100:
        out += b"\x00" * 8 + editor_text("")
    out += rect_pen_brush
    out += struct.pack("<H", 0)          # animation count (source lost)
    out += tail[-4:] if len(tail) >= 4 else b"\x00\x00\x00\x80"
    out += editor_text(name)
    if kind in (0x5002, 0x5004):
        # Proven byte-exact: editor metadata = count(12) + 00 00 + content[:10]
        out += struct.pack("<H", 12) + b"\x00\x00" + content[:10]
    else:
        out += struct.pack("<H", 12) + b"\x00" * 12 + content
    return out


def convert(data, fonts=None, ctx=None, stats=None):
    ctx = ctx or {}
    win = parse_runtime(data)
    donor = None
    if ctx.get("replace_plugins"):
        donor = find_label_donor(win["controls"]) or ctx.get("fallback_donor")
    out = bytearray(DOC_PREFIX)
    converted_items = []
    for kind, code, payload in win["controls"]:
        out_kind = kind
        converted = None
        if kind == 0x503d and ctx.get("replace_plugins"):
            if donor is None:
                if stats is not None:
                    _rpb, _base, name, c = parse_common_runtime(payload)
                    c.take(16)
                    stats.append(("plugin_kept_no_donor", c.text(), name))
            else:
                try:
                    converted, plugin, name = replace_plugin_with_label(
                        payload, donor,
                        fonts or ctx.get("fonts") or DEFAULT_FONTS,
                        ctx.get("variables") or [])
                    out_kind = 0x5008
                    if stats is not None:
                        stats.append(("plugin_replaced", plugin, name))
                except Exception as exc:
                    converted = None
                    if stats is not None:
                        stats.append(("plugin_replace_failed", repr(exc)))
        if converted is None:
            try:
                converted = convert_control(kind, code, payload, fonts, ctx, stats)
            except Exception as exc:
                if stats is not None:
                    stats.append((kind, f"skipped:{exc!r}"))
                print(
                    f"CẢNH BÁO: bỏ qua 1 control chưa hỗ trợ (type={kind:#x}, {exc}) "
                    f"trong cửa sổ '{win.get('name', '?')}' để tiếp tục khôi phục."
                )
                continue
        converted_items.append((out_kind, converted))
    out += struct.pack("<I", len(converted_items))
    for out_kind, converted in converted_items:
        if len(converted) < 0xFFFF:
            out += struct.pack("<IH", out_kind, len(converted))
        else:
            out += struct.pack("<IHI", out_kind, 0xFFFF, len(converted))
        out += converted
    out += build_trailer(win, ctx)
    return bytes(out), win


def editor_controls(data):
    pos = len(DOC_PREFIX)
    count = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    controls = []
    for _ in range(count):
        kind, size = struct.unpack_from("<IH", data, pos)
        pos += 6
        if size == 0xFFFF:
            size = struct.unpack_from("<I", data, pos)[0]
            pos += 4
        controls.append((kind, data[pos:pos + size]))
        pos += size
    return controls, data[pos:]


def runtime_name_rect(kind, payload):
    """(name, absolute rect) from a runtime control payload.

    Shapes: rect at 7, tail at 55, name length at 59.  Others: rect
    at 9, animation/base tail at 57, name length at 61.  Proven on
    all 2312 sample controls.
    """
    if kind in (0x5002, 0x5004):
        rect = struct.unpack_from("<4i", payload, 7)
        name_at = 59
    else:
        rect = struct.unpack_from("<4i", payload, 9)
        name_at = 61
    n = struct.unpack_from("<I", payload, name_at)[0]
    return payload[name_at + 4:name_at + 4 + n].decode("utf-8"), rect


def editor_rect_offset(payload):
    """Rect offset in an editor payload: link-style header (style
    bit 0x100) inserts 8 zero bytes + an empty text before the rect."""
    style = struct.unpack_from("<I", payload, 4)[0]
    return 24 if style & 0x100 else 12


def check(objects_dir, wnduser_dir):
    rt_files = sorted(p for p in Path(objects_dir).glob("*.bin")
                      if ".raw." not in p.name and 6 <= int(p.name[:2]) <= 46)
    exact_windows = 0
    total_rt = total_ed = exact_controls = 0
    by_type = {}
    # Recursive flat-equivalence counters (see module docstring).
    flat = dict(order=0, name=0, rect=0, masked=0, same_len=0, children=0)
    for idx, rf in enumerate(rt_files):
        data = rf.read_bytes()
        ctx = load_context(objects_dir)
        fallbacks = []
        converted, win = convert(data, ctx=ctx, stats=fallbacks)
        editor = (Path(wnduser_dir) / f"{idx:03d}_lbObjects.bin").read_bytes()
        ed_controls, ed_trailer = editor_controls(editor)
        total_rt += len(win["controls"])
        total_ed += len(ed_controls)
        # Exact control match by type+payload anywhere in the window.
        ed_flat = flatten_editor_controls(ed_controls)
        ed_set = {(e['kind'], e['payload']) for e in ed_flat}
        for (kind, code, payload), entry in zip(win["controls"], ed_flat):
            conv = convert_control(kind, code, payload, ctx=ctx)
            hit = (kind, conv) in ed_set
            exact_controls += hit
            a, b = by_type.get(kind, (0, 0))
            by_type[kind] = (a + hit, b + 1)
            # Flat output vs editor tree, aligned by depth-first order:
            # same kind, same name, same absolute rect (editor child
            # rect denormalised against its group rect), and payload
            # identical once the 16 rect bytes are masked (compares
            # action/animation/property bytes of same-length records).
            name, rect = runtime_name_rect(kind, payload)
            flat["order"] += kind == entry["kind"]
            flat["name"] += (editor_text(name) in entry["payload"]
                             and editor_text(name) in conv)
            conv_off = editor_rect_offset(conv)
            ed_off = editor_rect_offset(entry["payload"])
            ed_rect = struct.unpack_from("<4i", entry["payload"], ed_off)
            if entry["depth"]:
                flat["children"] += 1
                ed_rect = denormalize_rect(ed_rect, entry["group_rect"])
            flat["rect"] += (struct.unpack_from("<4i", conv, conv_off) == rect
                             and ed_rect == rect)
            if len(conv) == len(entry["payload"]) and conv_off == ed_off:
                flat["same_len"] += 1
                masked_conv = conv[:conv_off] + b"\x00" * 16 + conv[conv_off + 16:]
                masked_ed = (entry["payload"][:ed_off] + b"\x00" * 16
                             + entry["payload"][ed_off + 16:])
                flat["masked"] += masked_conv == masked_ed
        exact = converted == editor
        exact_windows += exact
        first_diff = next((i for i, (a, b) in enumerate(zip(converted, editor)) if a != b),
                          min(len(converted), len(editor)))
        print(f"{idx:02d} {win['name']}: rt_controls={len(win['controls'])} "
              f"ed_controls={len(ed_controls)} converted={len(converted)} "
              f"editor={len(editor)} exact={exact} first_diff={first_diff} "
              f"fallbacks={len(fallbacks)}")
    print(f"windows exact {exact_windows}/{len(rt_files)}; "
          f"runtime controls {total_rt}, editor controls {total_ed}, "
          f"controls byte-exact {exact_controls}/{total_rt}")
    for kind in sorted(by_type):
        hit, total = by_type[kind]
        print(f"  {kind:#06x}: {hit}/{total} byte-exact")
    print(f"flat equivalence vs editor tree ({flat['children']} group children): "
          f"dfs-order {flat['order']}/{total_rt}, name {flat['name']}/{total_rt}, "
          f"absolute-rect {flat['rect']}/{total_rt}, "
          f"payload masked-rect identical {flat['masked']}/{flat['same_len']} same-length")


def main(argv):
    if len(argv) == 4 and argv[1] == "--check":
        check(argv[2], argv[3])
        return 0
    replace_plugins = "--replace-plugins" in argv[1:]
    args = [a for a in argv[1:] if a != "--replace-plugins"]
    if len(args) != 2:
        print(__doc__)
        return 2
    stats = []
    objects_dir = Path(args[0]).parent
    if not any(".raw." not in p.name
               for p in objects_dir.glob("*language_font.bin")):
        print("warning: no sibling language_font.bin; font ids outside "
              "the small built-in fallback table will use a default "
              "font, and animation expressions need the sibling "
              "MCGS_DATACENTRE for variable names")
    converted, win = convert(Path(args[0]).read_bytes(),
                             ctx=load_context(objects_dir, replace_plugins),
                             stats=stats)
    fallbacks = [s for s in stats if isinstance(s[0], int)]
    if fallbacks:
        print(f"fallbacks: {len(fallbacks)} {fallbacks[:5]}")
    replaced = [s for s in stats if s[0] == "plugin_replaced"]
    plugins = sum(1 for kind, _c, _p in win["controls"] if kind == 0x503d)
    for s in stats:
        if s[0] in ("plugin_kept_no_donor", "plugin_replace_failed"):
            print(f"warning: plugin kept as-is in {win['name']}: {s[1:]}")
    print(f"plugin-replaced: {len(replaced)} "
          f"plugin-kept: {plugins - len(replaced)}")
    Path(args[1]).write_bytes(converted)
    print(f"OK {win['name']}: {len(win['controls'])} controls -> {len(converted)} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
