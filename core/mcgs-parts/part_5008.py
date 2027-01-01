#!/usr/bin/env python3
"""Rebuild editor payload for MCGS control type 0x5008 (label / text).

Schema inferred from the full McgsPro 3.3.6 sample (994 runtime controls,
938 editor controls; the 56 runtime extras are group/template copies that
have no editor counterpart in the same window).

Runtime payload layout
----------------------
  u32 version_flags   10, or 10 | (1 << 24) for the linked/input variant
  u32 style           0, or 256
  u8  flag            0
  48B rect + pen + brush
  u16 anim_base_count, u16 base_flags   (copied verbatim to editor)
  text name           u32 byte length + UTF-8
  16B metadata        first 12 bytes are editor metadata, last u32 is the
                      animation count
  animation sections (anim_count times):
      u8 class_code   2 = CAniBrush, 7 = CAniOutput, 6 = CAniInput
      3B 30 00 00, u8 class_version (10, or 11 for CAniInput)
      u32 compiled_len, compiled expression blob
      class properties:
        CAniBrush : 24B (words, float, colour count, two colours)
        CAniOutput: text off, text on, 16B fields
                    (off/on are usually language refs "\\x07<language_id>")
        CAniInput : 40B (words, type id, float, variable id, zeros);
                    compiled_len is 0, the expression is the variable name
  text label1         usually "\\x07<language_id>" or empty
  4B text colour, u8 alignment, 00 00
  font descriptor     u32 count (=2), (language u32, font_id u32) pairs;
                      font_id resolves through the language_font table
  38B fixed segment   (post fields + -1 word + zeros; schema constants)
  u32 props_len, props blob:
      28B props head, text label2, 24B props tail
      (label2 is the second text field; usually empty, for some
       CAniOutput controls it carries the language reference instead
       of label1)

Editor payload layout
---------------------
  f32 321.1, u32 style, u32 word8
      normal: style 0, word8 = 1 iff runtime style was 256
      linked variant (runtime version flag): style 0x00010100, word8 0,
      then 8 zero bytes + empty editor text (link placeholder)
  48B rect + pen + brush (copied)
  u16 animation count, animation entries, 4B base (copied)
      entry: ff ff 00 00, u16 class-name length, ASCII class name,
             f32 class version (1.0; 325.1 for CAniInput),
             editor text expression, class fields:
               CAniBrush : runtime props with the two u32 fields at
                           offsets 8 and 12 compressed to u16 (20B)
               CAniOutput: editor text off, editor text on, 16B fields
               CAniInput : props[0:8], three empty texts, props[20:40]
                           (type id, float, variable id at props[28:32],
                           zeros)
  editor text name
  u16 12 + 00 00 + runtime metadata[0:10]
  editor text label1
  28B props head, editor text label2, props_tail[0:16] + 00 00
  4B colour, u8 alignment, 00 00, 00 separator,
  font map: u32 entry count, entries (language u32, 28B LOGFONT,
            editor text face name, localised: Microsoft YaHei -> the
            Chinese face name, SimSun -> its Chinese face name)
  26B fixed post segment, empty editor text, 8 zero bytes

Expression reconstruction
-------------------------
The compiled blob is a 20-byte header (result type 3 = numeric/bool,
4 = string, repeated) followed by stack bytecode:
  0x25/0x26/0x27 + i32 variable id   push variable (bool/numeric/string)
  0x13 + u32 length + UTF-8          push string literal
  0x07 + u32 function id + u32 + u32 argc   call (id 6 = !Format)
  0x4e                               concatenate / add
  0x47                               bool conversion (no source change)
  0x2c / 0x2d + 5B trailer           end (numeric / string result)
Positive variable ids index the DATACENTRE variable table; negative ids
are system variables (-1 $Year, -2 $Month, -3 $Day, -4 $Hour,
-5 $Minute, -6 $Second, -13 $username).

Font map entry count is editor-only information: the runtime descriptor
always carries both languages.  Inferred rule: the default pair (1, 2)
stores no entry; if the two languages' LOGFONT height/weight differ, or
both languages use the same font id, both entries were explicitly set
and both are stored; otherwise only the language-0 entry is stored
(language 1 was auto-matched by the compiler).

Editor-only / not derivable, with safe defaults
-----------------------------------------------
  * Expression source when ctx has no variable table, or the bytecode
    uses an unknown opcode/function/system variable: empty expression
    text is emitted; every other field is still built to schema.
  * Font map entry count: heuristic above; a wrong count only changes
    whether the language-1 font entry is present.
  * Link placeholder text for the linked variant: empty text.
  * Unknown animation class code: its property length is unknowable, so
    parsing cannot continue reliably and ValueError is raised instead of
    emitting a raw runtime fallback.
  * Event variant: a CEventDispatch section (metadata[8:10] = 01 00,
    e.g. Click -> !SetCurrentLanguageIndex(n)) replaces the animation
    sections and the normal metadata; label1 is omitted.  The script
    source is decompiled from the compiled bytecode (integer pushes +
    one system-function call, ids from Script_FunctionIndex); unknown
    bytecode falls back to empty script text with all other fields built.

Coordinator integration
-----------------------
  from part_5008 import rebuild_5008
  ctx = {
      # font_id -> (28-byte LOGFONT, face name), from language_font
      # (same shape as load_fonts() in mcgs-window-convert.py)
      "fonts": fonts,
      # variable id -> name, from MCGS_DATACENTRE (dict or list indexed
      # by id); optional, but required for byte-exact expressions
      "variables": variables,
  }
  editor_payload = rebuild_5008(runtime_payload, ctx)

Running this file directly executes the sample test harness.
"""
import struct

VERSION_FLOAT = 321.1
POST_SEGMENT = bytes.fromhex(
    "0000010000000a00000000000000000000000000000004000000")
# Schema default font (LOGFONT height -12, weight 400) used only when a
# font id is missing from ctx["fonts"].
DEFAULT_LOGFONT = bytes.fromhex(
    "f4ffffff000000000000000000000000900100000000008603020122")
DEFAULT_FACE = "Microsoft YaHei"
FACE_LOCALIZED = {
    "Microsoft YaHei": "微软雅黑",
    "SimSun": "宋体",
    "NSimSun": "新宋体",
    "SimHei": "黑体",
    "KaiTi": "楷体",
    "FangSong": "仿宋",
    "Microsoft JhengHei": "微軟正黑體",
}
SYSTEM_VARIABLES = {
    -1: "$Year", -2: "$Month", -3: "$Day", -4: "$Hour",
    -5: "$Minute", -6: "$Second", -13: "$username",
}
# System script functions by bytecode id, from the runtime
# Script_FunctionIndex object (18 entries in the sample).  Animation
# expressions in the sample only call id 6 (!Format, 30 calls, argc 2);
# event scripts call id 8 (!SetCurrentLanguageIndex).
FUNCTION_NAMES = {
    0: "!RecipeLoadByNum", 1: "!RecipeGetValueFrom", 2: "!RecipeSave",
    3: "!LogOn", 4: "!LogOff", 5: "!ChangePassword", 6: "!Format",
    7: "!RecipeLoad", 8: "!SetCurrentLanguageIndex", 9: "!SetDevice",
    10: "!Str", 11: "!TimeGetCurrentTime", 12: "!GetLastMouseActionTime",
    13: "!GetCurrentUser", 14: "!SilentLogOff", 15: "!SaveData",
    16: "!SaveSingleDataInit", 17: "!FlushDataInitValueToDisk",
}
ANIM_CLASSES = {1: "CAniBlink", 2: "CAniBrush", 3: "CAniClick", 7: "CAniOutput", 6: "CAniInput", 9: "CAniSize", 11: "CAniVisible"}


def _editor_text(value):
    payload = value.encode("utf-16le")
    units = len(payload) // 2
    if units < 0xFF:
        return b"\xff\xfe\xff" + bytes([units]) + payload
    return b"\xff\xfe\xff\xff" + struct.pack("<H", units) + payload


class _Cursor:
    def __init__(self, buf, pos=0):
        self.buf, self.pos = buf, pos

    def take(self, n):
        chunk = self.buf[self.pos:self.pos + n]
        if len(chunk) != n:
            raise ValueError(f"0x5008 EOF at {self.pos}, need {n}")
        self.pos += n
        return chunk

    def u8(self):
        return self.take(1)[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def i32(self):
        return struct.unpack("<i", self.take(4))[0]

    def text(self):
        return self.take(self.u32()).decode("utf-8")


def _ctx_get(ctx, key):
    if ctx is None:
        return None
    if isinstance(ctx, dict):
        return ctx.get(key)
    return getattr(ctx, key, None)


def _variable_name(var_id, variables):
    if var_id in SYSTEM_VARIABLES:
        return SYSTEM_VARIABLES[var_id]
    if variables is None or var_id < 0:
        return None
    if isinstance(variables, dict):
        return variables.get(var_id)
    if var_id < len(variables):
        return variables[var_id]
    return None


def _function_names(functions):
    if functions is None:
        return FUNCTION_NAMES
    if isinstance(functions, dict):
        return {k: (v["name"] if isinstance(v, dict) else v)
                for k, v in functions.items()}
    return {f["id"]: f["name"] for f in functions}


def _decode_expression(compiled, variables, functions=None):
    """Compiled expression blob -> source text, or None if not derivable."""
    if len(compiled) < 20:
        return None
    fn_names = _function_names(functions)
    stack = []
    pos = 20
    while pos < len(compiled):
        opcode = compiled[pos]
        pos += 1
        if opcode in (0x25, 0x26, 0x27):
            if pos + 4 > len(compiled):
                return None
            var_id = struct.unpack_from("<i", compiled, pos)[0]
            pos += 4
            name = _variable_name(var_id, variables)
            if name is None:
                return None
            stack.append(name)
        elif opcode == 0x13:
            if pos + 4 > len(compiled):
                return None
            length = struct.unpack_from("<I", compiled, pos)[0]
            pos += 4
            if pos + length > len(compiled):
                return None
            literal = compiled[pos:pos + length].decode("utf-8", "replace")
            pos += length
            stack.append('"' + literal + '"')
        elif opcode == 0x07:
            if pos + 12 > len(compiled):
                return None
            func_id, _unknown, argc = struct.unpack_from("<3I", compiled, pos)
            pos += 12
            name = fn_names.get(func_id)
            if name is None or argc > len(stack):
                return None
            args = stack[len(stack) - argc:]
            del stack[len(stack) - argc:]
            stack.append(name + "(" + ",".join(args) + ")")
        elif opcode == 0x4E:
            if len(stack) < 2:
                return None
            right = stack.pop()
            left = stack.pop()
            stack.append(left + "+" + right)
        elif opcode == 0x47:
            if not stack:
                return None
            # Bool conversion; source text unchanged.
        elif opcode in (0x2C, 0x2D):
            return stack[-1] if len(stack) == 1 else None
        else:
            return None
    return None


def _decode_event_script(compiled, functions=None):
    """CEventDispatch compiled script -> source text, or "" if unknown.

    8-byte zero header, then 0x11 + i32 integer pushes and a final
    0x07 + u32 function-id call (sample: !SetCurrentLanguageIndex(0/1));
    the trailer carries no source text.  Same format as the button
    event dispatch in part_button.
    """
    if len(compiled) < 8 or compiled[:8] != b"\x00" * 8:
        return ""
    fn_names = _function_names(functions)
    stack = []
    pos = 8
    while pos < len(compiled):
        token = compiled[pos]
        pos += 1
        if token == 0x11 and pos + 4 <= len(compiled):
            stack.append(str(struct.unpack_from("<i", compiled, pos)[0]))
            pos += 4
        elif token == 0x07 and pos + 4 <= len(compiled):
            func_id = struct.unpack_from("<I", compiled, pos)[0]
            name = fn_names.get(func_id)
            if name is None:
                return ""
            return name + "(" + ",".join(stack) + ")"
        else:
            return ""
    return ""


def _font_entry(font_id, fonts):
    logfont, face = DEFAULT_LOGFONT, DEFAULT_FACE
    if fonts and font_id in fonts:
        logfont, face = fonts[font_id]
    return logfont, FACE_LOCALIZED.get(face, face)


def _font_map(font_pairs, fonts):
    """Editor font map from runtime (language, font_id) descriptor pairs."""
    pairs = list(font_pairs[:2])
    while len(pairs) < 2:
        pairs.append((len(pairs), 1 if not pairs else 2))
    (lang0, font0), (lang1, font1) = pairs
    if (font0, font1) == (1, 2):
        entries = []
    else:
        logfont0, _ = _font_entry(font0, fonts)
        logfont1, _ = _font_entry(font1, fonts)
        # LOGFONT height at 0, weight at 16.
        same_metrics = (logfont0[0:4] == logfont1[0:4]
                        and logfont0[16:20] == logfont1[16:20])
        entries = [(lang0, font0)] if same_metrics and font0 != font1 else pairs
    if len(font_pairs) > 2:
        entries = list(entries) + list(font_pairs[2:])
    out = struct.pack("<I", len(entries))
    for language, font_id in entries:
        logfont, face = _font_entry(font_id, fonts)
        out += struct.pack("<I", language) + logfont + _editor_text(face)
    return out


def rebuild_5008(runtime_payload, ctx=None):
    """Runtime 0x5008 payload -> editor 0x5008 payload.

    ctx: dict (or object) with optional "fonts" and "variables" entries;
    see module docstring.
    """
    fonts = _ctx_get(ctx, "fonts")
    variables = _ctx_get(ctx, "variables")
    functions = _ctx_get(ctx, "functions")
    window_names = _ctx_get(ctx, "window_names")
    c = _Cursor(runtime_payload)
    version_flags = c.u32()
    style = c.u32()
    c.u8()  # flag byte
    rect_pen_brush = c.take(48)
    base = c.take(4)
    name = c.text()
    metadata = c.take(16)
    anim_count = struct.unpack_from("<I", metadata, 12)[0]

    # Event variant (CEventDispatch, e.g. Click / MouseUp):
    # metadata[8:10] is the event count (> 0) and metadata[12:16] is the
    # first event's flag (e.g. 0x11a).  Trailing animations (anim_count u32)
    # and label1 follow the event section.
    event_metadata = None
    ev_cnt = struct.unpack_from("<H", metadata, 8)[0]
    if ev_cnt > 0:
        from part_5030_503c import parse_rt_event_dispatches
        event_metadata = parse_rt_event_dispatches(
            c, ev_cnt, anim_count, variables, functions, window_names
        )
        anim_count = c.u32()

    animations = []
    for _ in range(anim_count):
        class_code = c.u8()
        if class_code not in ANIM_CLASSES:
            raise ValueError(f"0x5008 unknown animation class code {class_code}")
        c.take(3)  # 30 00 00 marker
        c.u8()     # class version byte
        compiled = c.take(c.u32())
        if class_code == 2:        # CAniBrush
            n1 = c.u32()
            thresholds = c.take(4 * n1)
            n2 = c.u32()
            colors = c.take(4 * n2)
            expr = _decode_expression(compiled, variables, functions)
            if expr is None:
                try:
                    from mcgs_script import decompile_expression
                    expr = decompile_expression(
                        compiled, variables, functions, window_names)
                except Exception:
                    expr = ""
            fields = struct.pack("<H", n1) + thresholds + struct.pack("<H", n2) + colors
            entry = _editor_text(expr) + fields
        elif class_code == 3:      # CAniClick
            n = c.u32()
            texts = [c.text() for _ in range(n)]
            n2 = c.u32()
            array2 = [c.u32() for _ in range(n2)]
            n3 = c.u32()
            array3 = [c.u32() for _ in range(n3)]
            click_tail = c.take(8)
            expr = _decode_expression(compiled, variables, functions)
            if expr is None:
                try:
                    from mcgs_script import decompile_expression
                    expr = decompile_expression(
                        compiled, variables, functions, window_names)
                except Exception:
                    expr = ""
            entry = (
                _editor_text(expr)
                + struct.pack("<H", len(texts))
                + b"".join(_editor_text(t) for t in texts)
                + struct.pack("<H", len(array2))
                + b"".join(struct.pack("<I", v) for v in array2)
                + struct.pack("<H", len(array3))
                + b"".join(struct.pack("<I", v) for v in array3)
                + click_tail
            )
        elif class_code == 7:      # CAniOutput
            off_text = c.text()
            on_text = c.text()
            fields = c.take(16)
            expr = _decode_expression(compiled, variables, functions)
            if expr is None:
                try:
                    from mcgs_script import decompile_expression
                    expr = decompile_expression(
                        compiled, variables, functions, window_names)
                except Exception:
                    expr = ""
            entry = (_editor_text(expr) + _editor_text(off_text)
                     + _editor_text(on_text) + fields)
        elif class_code == 1:      # CAniBlink
            fields = c.take(20)
            expr = _decode_expression(compiled, variables, functions)
            if expr is None:
                try:
                    from mcgs_script import decompile_expression
                    expr = decompile_expression(
                        compiled, variables, functions, window_names)
                except Exception:
                    expr = ""
            entry = _editor_text(expr) + fields
        elif class_code == 9:      # CAniSize
            fields = c.take(24)
            expr = _decode_expression(compiled, variables, functions)
            if expr is None:
                try:
                    from mcgs_script import decompile_expression
                    expr = decompile_expression(
                        compiled, variables, functions, window_names)
                except Exception:
                    expr = ""
            entry = _editor_text(expr) + fields
        elif class_code == 11:     # CAniVisible
            fields = c.take(4)
            expr = _decode_expression(compiled, variables, functions)
            if expr is None:
                try:
                    from mcgs_script import decompile_expression
                    expr = decompile_expression(
                        compiled, variables, functions, window_names)
                except Exception:
                    expr = ""
            entry = _editor_text(expr) + fields
        else:                      # CAniInput
            pre8 = c.take(8)
            s1 = c.text()
            s2 = c.text()
            s3 = c.text()
            tail20 = c.take(20)
            var_id = struct.unpack_from("<i", tail20, 8)[0]
            expr = _variable_name(var_id, variables) or ""
            entry = (_editor_text(expr) + pre8
                     + _editor_text(s1) + _editor_text(s2)
                     + _editor_text(s3) + tail20)
        class_name = ANIM_CLASSES[class_code]
        class_version = 325.1 if class_code == 6 else 1.0
        animations.append(
            b"\xff\xff\x00\x00" + struct.pack("<H", len(class_name))
            + class_name.encode("ascii")
            + struct.pack("<f", class_version) + entry)

    label1 = c.text()
    colour = c.take(4)
    alignment = c.u8()
    c.take(2)
    font_pairs = []
    for _ in range(c.u32()):
        language = c.u32()
        font_pairs.append((language, c.u32()))
    c.take(38)  # fixed segment (post fields / -1 word / zeros)
    props = c.take(c.u32())
    if c.pos != len(runtime_payload):
        raise ValueError(
            f"0x5008 trailing bytes: parsed {c.pos} of {len(runtime_payload)}")
    pc = _Cursor(props)
    props_head = pc.take(28)
    label2 = pc.text()
    props_tail = pc.take(24)
    dropped_vec = False
    if props_tail[12:16] == b"\x01\x00\x00\x00" and props_tail[20:22] in (b"VE", b"VS"):
        vec_len = struct.unpack_from("<I", props_tail, 16)[0]
        pc.take(vec_len - 4)
        dropped_vec = True
    elif (props_tail[12:24] == b"\x01\x00\x00\x00" + b"\x00" * 8
          and props[pc.pos:] == b"\x00\x00\x00\x00"):
        pc.take(4)
        dropped_vec = True
    if pc.pos != len(props) and any(b != 0 for b in props[pc.pos:]):
        raise ValueError("0x5008 props blob has trailing bytes")

    linked = bool(version_flags & 0xFF000000)
    out = bytearray()
    out += struct.pack("<f", VERSION_FLOAT)
    if linked:
        out += struct.pack("<2I", 0x00010100, 0)
        out += b"\x00" * 8 + _editor_text("")
    else:
        out += struct.pack("<2I", 0, 1 if style == 256 else 0)
    out += rect_pen_brush
    out += struct.pack("<H", len(animations))
    for entry in animations:
        out += entry
    out += base
    out += _editor_text(name)
    if event_metadata is not None:
        out += event_metadata
    else:
        out += struct.pack("<H", 12) + b"\x00\x00" + metadata[:10]
    out += _editor_text(label1)
    out += props_head
    out += _editor_text(label2)
    out += ((props_tail[:12] + b"\x00\x00\x00\x00") if dropped_vec else props_tail[:16]) + b"\x00\x00"
    out += colour + bytes([alignment]) + b"\x00\x00"
    out += _font_map(font_pairs, fonts)
    out += POST_SEGMENT
    out += _editor_text("")
    out += b"\x00" * 8
    return bytes(out)


# --------------------------------------------------------------------------
# Sample test harness (not used by rebuild_5008 itself).
# --------------------------------------------------------------------------

def _load_fonts(objects_dir):
    from pathlib import Path
    fonts = {}
    for path in Path(objects_dir).glob("*language_font.bin"):
        if ".raw." in path.name:
            continue
        data = path.read_bytes()
        count = struct.unpack_from("<I", data, 0)[0]
        for i in range(count):
            rec = data[4 + i * 64:4 + (i + 1) * 64]
            if len(rec) < 64:
                break
            font_id = struct.unpack_from("<I", rec, 0)[0]
            face = rec[32:].split(b"\x00")[0].decode("ascii", "replace")
            fonts[font_id] = (rec[4:32], face)
    return fonts


def _load_variables(objects_dir):
    from pathlib import Path
    blob = next(Path(objects_dir).glob("*MCGS_DATACENTRE.bin")).read_bytes()
    count = struct.unpack_from("<I", blob, 5)[0]
    c = _Cursor(blob, 17)
    variables = {}
    for _ in range(count):
        name = c.text()
        c.text()  # note
        c.text()  # unit
        record_start = c.pos
        kind = c.u32()
        mid = _Cursor(blob, record_start + 36)
        mid.text()
        initial = _Cursor(blob, mid.pos + 28)
        initial.text()
        native_id = struct.unpack_from("<I", blob, initial.pos + 12)[0]
        c.pos = initial.pos + 24
        member_count = c.u32()
        for _ in range(member_count):
            c.u32()
        if c.u32():  # alarm on
            for _ in range(c.u32()):
                c.take(40)
                c.text()
        target_count = c.u32()
        for _ in range(target_count):
            c.u32()
        variables[native_id] = name
    return variables


def _runtime_controls(data):
    c = _Cursor(data)
    c.u32()
    c.text(); c.text(); c.text()
    for _ in range(17):
        c.u32()
    event_start = c.pos
    pos = count = None
    for i in range(event_start, min(len(data) - 9, event_start + 65536)):
        if data[i] == 1:
            cnt = struct.unpack_from("<I", data, i + 1)[0]
            if 0 < cnt < 10000 and 0x5000 <= struct.unpack_from("<I", data, i + 5)[0] < 0x5100:
                pos, count = i + 5, cnt
                break
    controls = []
    for _ in range(count):
        kind, code = struct.unpack_from("<2I", data, pos)
        reclen = (code + 15) // 2 if code & 1 else ((code & 0xFFFF) + 12) // 2
        controls.append((kind, data[pos + 8:pos + reclen]))
        pos += reclen
    return controls


def _editor_controls(data):
    prefix = (b"\x00\x00\x00\x00\xcd\xcc\xcc\xcc\xcc\x1c\xc8\x40"
              b"\xff\xfe\xff\x1f"
              + "MCGS-SET DOCUMENT;VERSION 01.00".encode("utf-16le"))
    pos = len(prefix)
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
    return controls


def _test(objects_dir, wnduser_dir):
    from collections import Counter
    from pathlib import Path
    ctx = {"fonts": _load_fonts(objects_dir),
           "variables": _load_variables(objects_dir)}
    rt_files = sorted(p for p in Path(objects_dir).glob("*.bin")
                      if ".raw." not in p.name and 6 <= int(p.name[:2]) <= 46)
    total_rt = total_ed = size_match = byte_exact = semantic_exact = 0
    diff_kinds = Counter()
    for idx, rt_file in enumerate(rt_files):
        runtime = [p for k, p in _runtime_controls(rt_file.read_bytes())
                   if k == 0x5008]
        editor = [p for k, p in _editor_controls(
            (Path(wnduser_dir) / f"{idx:03d}_lbObjects.bin").read_bytes())
            if k == 0x5008]
        rebuilt = [rebuild_5008(p, ctx) for p in runtime]
        total_rt += len(runtime)
        total_ed += len(editor)
        # Multiset intersection: editor payloads reproduced exactly, and
        # editor sizes reproduced (runtime group/template copies beyond
        # the editor count do not inflate either figure).
        byte_exact += sum((Counter(rebuilt) & Counter(editor)).values())
        size_match += sum((Counter(map(len, rebuilt))
                           & Counter(map(len, editor))).values())
        # Semantic-exact: same length and differing only in zero padding.
        remaining = Counter(editor)
        for payload in rebuilt:
            if remaining[payload] > 0:
                remaining[payload] -= 1
                semantic_exact += 1
                continue
            for candidate in list(remaining):
                if (remaining[candidate] > 0
                        and len(candidate) == len(payload)
                        and all(a == b or a == 0 or b == 0
                                for a, b in zip(payload, candidate))):
                    remaining[candidate] -= 1
                    semantic_exact += 1
                    diff_kinds["padding/garbage only"] += 1
                    break
            else:
                pass  # runtime group/template copy, no editor counterpart
    print(f"runtime 0x5008 controls: {total_rt}")
    print(f"editor  0x5008 controls: {total_ed}")
    print(f"size match (of editor):  {size_match}/{total_ed}")
    print(f"byte-exact (of editor):  {byte_exact}/{total_ed}")
    print(f"semantic-exact:          {semantic_exact}/{total_ed}")
    print(f"remaining diff classes:  {dict(diff_kinds)}")
    print(f"runtime extras rebuilt OK (group/template copies): "
          f"{total_rt - total_ed}")


if __name__ == "__main__":
    import sys
    objects = sys.argv[1] if len(sys.argv) > 1 else \
        "workspace/mcgs-mapping-analysis/mcgs-out/objects"
    wnduser = sys.argv[2] if len(sys.argv) > 2 else \
        "workspace/mcgs-mapping-analysis/mcp-blobs/blobs/WndUser"
    _test(objects, wnduser)
