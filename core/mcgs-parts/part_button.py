#!/usr/bin/env python3
"""Extended semantic rebuild for MCGS button (0x5027) and picture/
animation display (0x5028) controls: runtime payload -> editor payload.

Drop-in compatible with mcgs-window-convert.py:
    convert_button(payload, fonts)   # same signature as existing converter
    convert_5028(payload, fonts)
`fonts` is the language_font table {id: (LOGFONT28 bytes, face name)}
as produced by the converter's load_fonts(); DEFAULT_FONTS is only a
fallback for the ids seen in the sample.

Schema reverse-engineered on the McgsPro 3.3.6 sample (41 windows,
295 buttons, 35x 0x5028).  Everything is rebuilt field by field from
runtime semantics; the only constants are schema defaults documented
at each site (confirm time, VECT thumbnail size).  The event-dispatch
script source is decompiled from its compiled bytecode (function ids
from the runtime Script_FunctionIndex; sample Click ->
!ChangePassword() rebuilds byte-for-byte).

0x5027 runtime layout (all u32 LE, texts u32-length + UTF-8):
  version (low=11, high byte = editor style flags), style=0, ext byte
  (0x80 -> editor ext word 0x80000000), rect/pen/brush 48, anim u16,
  base 2, name, meta16 (event flag in word2/byte12),
  [event section 68B if meta flag], caption_words2, caption, align2,
  pic_len + picture blob (VE vector / PNG / JPEG; 0 = none),
  sep 0, font descriptor (count, (lang, font_id) pairs),
  action_words2, enabled expr, invert, script, compiled blob,
  safety 4 (byte0 = animation blob length), animation blob,
  action texts/ids/modes arrays,
  props: metalen, words18, caption, sep, font descriptor,
  props_pic_len + picture blob, paw2, down script,
  [up script only when props picture present], params5,
  6 arrays (int,text,int,text,int,int), press script, preserved,
  3 compiled byte-arrays (u32 counts), trailer 8
  (hold u16 at +5, tail flag at +7).

Editor layout mirrors this with UTF-16 texts, u16-count arrays,
font maps expanded through language_font, picture segments
(type16 VECT-in-BMP for VE, type2 raw image, [3,0,0] placeholder),
metadata = event section + 8 zero + byte_array(byte_array(props)
+ byte_array("")), animation as byte_array, tail
[0, hold u16, confirm u16, flag].

Font-map rule: runtime descriptor always carries lang0+lang1; the
editor stores lang0 unless it is the project default (id 1), and
lang1 only when its LOGFONT height differs from lang0 (otherwise the
compiler synthesised the same-height Times counterpart).

0x5028 is a picture/animation display: head words, then state blocks
(tag 01 00 01 00, or 03 00 03 00 for one sample text state; dims4,
layer name, 0, image blob or caption+font+colours), then a tail of
two variable bindings plus a segment carrying a compiled expression.
Editor states carry layer name first, the same tag, rect, signed dims
as doubles, image header [2,w,h,size]; runtime images are downscaled
copies of the editor originals, so the runtime image is emitted
(semantic-exact, not byte-exact when the original was larger).  The
metadata envelope and tail must be rebuilt in editor form (see
rebuild_5028/_5028_tail_ed): carrying either over in runtime form
desynchronises McgsPro's reader (数据读取失败 on every 0x5028).
"""
import re
import struct

VERSION_FLOAT_5027 = 317.1
VERSION_FLOAT_5028 = 325.111
CONFIRM_DEFAULT = 50          # editor-only; 50 in all 295 sample buttons
VECT_THUMB = {"main": (18, 19), "props": (20, 21)}  # editor thumbnail px

# System script functions by bytecode id, from the runtime
# Script_FunctionIndex object (18 entries in the sample; id 6 is
# !Format, id 8 !SetCurrentLanguageIndex, id 5 !ChangePassword).
FUNCTION_NAMES = {
    0: "!RecipeLoadByNum", 1: "!RecipeGetValueFrom", 2: "!RecipeSave",
    3: "!LogOn", 4: "!LogOff", 5: "!ChangePassword", 6: "!Format",
    7: "!RecipeLoad", 8: "!SetCurrentLanguageIndex", 9: "!SetDevice",
    10: "!Str", 11: "!TimeGetCurrentTime", 12: "!GetLastMouseActionTime",
    13: "!GetCurrentUser", 14: "!SilentLogOff", 15: "!SaveData",
    16: "!SaveSingleDataInit", 17: "!FlushDataInitValueToDisk",
}


def decompile_event_script(compiled, variables=None, functions=None,
                           window_names=None):
    """Event-dispatch compiled script -> source text, or "" if unknown.

    Prefers full script decompiler (which resolves per-project
    Script_FunctionIndex ids and variables/windows), with a minimal
    fallback for standalone callers.
    """
    try:
        from mcgs_script import decompile_script
        return decompile_script(compiled, variables, functions, window_names)
    except Exception:
        pass
    if len(compiled) < 8 or compiled[:8] != b"\x00" * 8:
        return ""
    if functions is None:
        fn_names = FUNCTION_NAMES
    elif isinstance(functions, dict):
        fn_names = {k: (v["name"] if isinstance(v, dict) else v)
                    for k, v in functions.items()}
    else:
        fn_names = {f["id"]: f["name"] for f in functions}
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
            pos += 4
            name = fn_names.get(func_id)
            if name is None:
                return ""
            stack = [name + "(" + ",".join(stack) + ")"]
            return stack[0]
        else:
            return ""
    return ""

DEFAULT_FONTS = {
    1: (bytes.fromhex("ecffffff000000000000000000000000900100000000008603020122"), "Microsoft YaHei"),
    2: (bytes.fromhex("ecffffff000000000000000000000000900100000000000003020112"), "Times New Roman"),
    5: (bytes.fromhex("efffffff000000000000000000000000900100000000008603020122"), "Microsoft YaHei"),
    6: (bytes.fromhex("edffffff000000000000000000000000900100000000000003020112"), "Times New Roman"),
    8: (bytes.fromhex("f2ffffff000000000000000000000000900100000000000003020112"), "Times New Roman"),
    16: (bytes.fromhex("f2ffffff000000000000000000000000900100000000008603020122"), "Microsoft YaHei"),
    17: (bytes.fromhex("f4ffffff000000000000000000000000900100000000008603020122"), "Microsoft YaHei"),
    19: (bytes.fromhex("efffffff000000000000000000000000900100000000000003020112"), "Times New Roman"),
}
FACE_LOCALIZED = {"Microsoft YaHei": "微软雅黑", "SimSun": "宋体",
                  "NSimSun": "新宋体", "SimHei": "黑体",
                  "KaiTi": "楷体", "FangSong": "仿宋",
                  "Microsoft JhengHei": "微軟正黑體"}


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def editor_text(value):
    payload = value.encode("utf-16le")
    units = len(payload) // 2
    if units < 0xFF:
        return b"\xff\xfe\xff" + bytes([units]) + payload
    return b"\xff\xfe\xff\xff" + struct.pack("<H", units) + payload


def write_count(n):
    return struct.pack("<H", n) if n < 0xFFFF else b"\xff\xff" + struct.pack("<I", n)


def byte_array(raw):
    return write_count(len(raw)) + raw


def int_array(values):
    return write_count(len(values)) + b"".join(struct.pack("<I", v & 0xFFFFFFFF) for v in values)


def text_array(values):
    return write_count(len(values)) + b"".join(editor_text(v) for v in values)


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


def _font_entry(font_id, fonts):
    logfont, face = (fonts or {}).get(font_id) or DEFAULT_FONTS.get(font_id) or DEFAULT_FONTS[16]
    return logfont, FACE_LOCALIZED.get(face, face)


def editor_font_map(pairs, fonts):
    """Runtime (lang, font_id) pairs -> editor font map (see module doc)."""
    entries = []
    if pairs:
        lang0, fid0 = pairs[0]
        if fid0 != 1:
            entries.append((lang0, fid0))
        if len(pairs) > 1:
            lang1, fid1 = pairs[1]
            h0 = struct.unpack_from("<i", _font_entry(fid0, fonts)[0], 0)[0]
            h1 = struct.unpack_from("<i", _font_entry(fid1, fonts)[0], 0)[0]
            if h1 != h0:
                entries.append((lang1, fid1))
        entries += list(pairs[2:])
    out = b"\x00" + struct.pack("<I", len(entries))
    for lang, fid in entries:
        logfont, face = _font_entry(fid, fonts)
        out += struct.pack("<I", lang) + logfont + editor_text(face)
    return out


def _parse_font_descriptor(c):
    count = c.u32()
    if count > 16:
        raise ValueError(f"font descriptor count {count}")
    return [(c.u32(), c.u32()) for _ in range(count)]


def _common_prefix(version_float, flag, ext, rpb, base):
    style = 256 | (flag << 16)
    ext_word = 0x80000000 if ext == 0x80 else 0
    out = struct.pack("<f", version_float)
    out += struct.pack("<2I", style, ext_word) + b"\x00" * 8 + editor_text("")
    out += rpb + struct.pack("<H", 0) + b"\x00\x00" + base
    return out


def _parse_common(payload):
    # Link/template-style header sets payload[2] == 1, inserting 12 extra bytes
    # before rect_pen_brush (normal controls have payload[2] == 0, offset 9).
    start = 21 if (len(payload) >= 77 and payload[2] == 1 and payload[8] in (0, 0x80)) else 9
    c = Cursor(payload, start)
    rpb = c.take(48)
    c.take(2)                    # animation count (0 in sample)
    base = c.take(2)
    name = c.text()
    return dict(flag=payload[3], ext=payload[8], rpb=rpb, base=base,
                name=name, cursor=c)


# ---------------------------------------------------------------- picture

def _image_dims(data):
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
        return struct.unpack_from(">2I", data, 16)
    if data[:3] == b"\xff\xd8\xff":                      # JPEG SOF0/2
        pos = 2
        while pos + 9 < len(data):
            if data[pos] != 0xFF:
                break
            marker = data[pos + 1]
            seglen = struct.unpack_from(">H", data, pos + 2)[0]
            if marker in (0xC0, 0xC1, 0xC2):
                h, w = struct.unpack_from(">2H", data, pos + 5)
                return w, h
            pos += 2 + seglen
    if data[:2] == b"BM" and len(data) >= 26:
        w, h = struct.unpack_from("<2i", data, 18)
        return abs(w), abs(h)
    if data[:2] == b"VS":
        m = re.search(rb'width="([\d.]+)(?:px)?"\s+height="([\d.]+)(?:px)?"', data[:512])
        if m:
            return round(float(m.group(1))), round(float(m.group(2)))
    return 0, 0


def _parse_ve(pic):
    c = Cursor(pic, 4)
    c.u32()                      # 0
    c.take(8)                    # timestamp/hash, not in editor
    c.take(6)                    # 00 00 + size word
    version, style = c.u32(), c.u32()
    ext = c.take(1)
    rpb, anim, base = c.take(48), c.take(2), c.take(2)
    name = c.text()
    a, b, z1, z2, count, subtype, code = (c.u32() for _ in range(7))
    sversion, sstyle = c.u32(), c.u32()
    sext = c.take(1)
    srpb, sanim, sbase = c.take(48), c.take(2), c.take(2)
    sname = c.text()
    smeta = c.take(16)
    rest = pic[c.pos:]
    return locals()


def _vect_segment(pic, slot):
    d = _parse_ve(pic)
    # SVG natural size -> sub-control metadata W/H (rounded px)
    m = re.search(rb'width="([\d.]+)px"\s+height="([\d.]+)px"', d["rest"])
    sw, sh = (round(float(m.group(1))), round(float(m.group(2)))) if m else (0, 0)
    rest_ed = d["rest"]          # svg-len + 'VS' + svg-len + svg, verbatim
    smeta_ed = (struct.pack("<I", 12) + d["smeta"][:10]
                + struct.pack("<3I", 2, sw, sh))
    sub = (struct.pack("<f", 1.0) + b"\x00" * 8 + d["srpb"] + d["sanim"]
           + b"\x00\x00" + d["sbase"] + editor_text(d["sname"])
           + smeta_ed + rest_ed)
    archive = (struct.pack("<2I", 105, 47) + b"\x01\x00\xff\xff\x00\x00"
               + struct.pack("<H", 9) + b"CDrawCell"
               + struct.pack("<f", VERSION_FLOAT_5027) + b"\x00" * 8
               + d["rpb"] + d["anim"] + b"\x00\x00" + d["base"]
               + editor_text(d["name"])
               + struct.pack("<I", 12)
               + struct.pack("<2I", d["a"], d["b"]) + b"\x00\x00"
               + struct.pack("<2I", d["count"], d["subtype"])
               + write_count(len(sub)) + sub)
    vect = b"VECT" + struct.pack("<I", len(archive) - 8) + archive
    w, h = VECT_THUMB[slot]
    stride = ((w * 3 + 3) // 4) * 4
    if len(vect) > stride * h:                    # grow thumbnail to fit
        h = -(-len(vect) // stride)
    bmp_size = 54 + stride * h
    bmp = (b"BM" + struct.pack("<IHHI", bmp_size, 0, 0, 54)
           + struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0,
                         stride * h, 0, 0, 0, 0)
           + vect + b"\x00" * (bmp_size - 54 - len(vect)))
    return struct.pack("<4I", 16, w, h, bmp_size) + bmp


def _vect_segment_5039(pic, slot, fonts=None, variables=None,
                       functions=None, window_names=None):
    """McgsPro 3.5.x VE+0x5039 vector button skin -> VECT-in-BMP segment."""
    if pic[:2] != b"VE" or len(pic) < 22:
        raise ValueError("not VE 0x5039")
    ck, cc = struct.unpack_from("<2I", pic, 14)
    if ck != 0x5039:
        raise ValueError(f"unexpected VE root kind {ck:#x}")
    reclen = (cc + 15) // 2 if cc & 1 else ((cc & 0xFFFF) + 12) // 2
    if 14 + reclen > len(pic):
        raise ValueError("VE 0x5039 payload truncated")
    cp = pic[22:14 + reclen]
    x0, y0, x1, y1 = struct.unpack_from("<4i", cp, 9)
    vw, vh = max(1, x1 - x0), max(1, y1 - y0)

    from part_5008 import rebuild_5008
    from part_plugin_misc import convert_bitmap
    from part_shape_group import SHAPE_KINDS, convert_shape, convert_symbol_5039

    def conv_child(k, c, p):
        if k in SHAPE_KINDS:
            return convert_shape(
                k, c, p, variables, functions=functions, window_names=window_names)
        if k == 0x5008:
            return rebuild_5008(
                p, {"fonts": fonts, "variables": variables or [],
                    "functions": functions, "window_names": window_names})
        if k == 0x5009:
            return convert_bitmap(
                p, fonts=fonts, allow_animation_loss=True, var_names=variables,
                functions=functions, window_names=window_names)
        if k == 0x5039:
            return convert_symbol_5039(
                p, variables, conv_child, functions=functions,
                window_names=window_names)
        raise ValueError(f"unsupported VE child {k:#x}")

    ed_5039 = convert_symbol_5039(
        cp, variables, conv_child, functions=functions, window_names=window_names)
    archive = (struct.pack("<2I", vw, vh)
               + b"\x01\x00\xff\xff\x00\x00"
               + struct.pack("<H", 9) + b"CDrawCell"
               + ed_5039)
    vect = b"VECT" + struct.pack("<I", len(archive) - 8) + archive
    w, h = VECT_THUMB[slot]
    stride = ((w * 3 + 3) // 4) * 4
    if len(vect) > stride * h:
        h = -(-len(vect) // stride)
    bmp_size = 54 + stride * h
    bmp = (b"BM" + struct.pack("<IHHI", bmp_size, 0, 0, 54)
           + struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0,
                         stride * h, 0, 0, 0, 0)
           + vect + b"\x00" * (bmp_size - 54 - len(vect)))
    return struct.pack("<4I", 16, w, h, bmp_size) + bmp


def picture_segment(pic, slot, fonts=None, variables=None,
                    functions=None, window_names=None):
    """Runtime picture blob -> editor picture segment (main/props slot)."""
    if not pic:
        return struct.pack("<3I", 3, 0, 0) if slot == "main" else b""
    if pic[:2] == b"VE":
        try:
            if b"VS" in pic:
                return _vect_segment(pic, slot)
            return _vect_segment_5039(
                pic, slot, fonts, variables, functions, window_names)
        except Exception:
            return struct.pack("<3I", 3, 0, 0) if slot == "main" else b""
    w, h = _image_dims(pic)
    return struct.pack("<4I", 2, w, h, len(pic)) + pic


# ------------------------------------------------------------------ button

def parse_button_runtime(payload, pictures=None):
    d = _parse_common(payload)
    c = d["cursor"]
    d["meta16"] = c.take(16)
    d["event"] = None
    if _u32(d["meta16"], 8) == 1 and d["meta16"][12] == 1:
        # Event record (same shape as the 0x5008 CEventDispatch):
        # name text, 8 zero bytes, -1 word, compiled length, zero word,
        # compiled script, 12 zero bytes.  Sample: Click, 27-byte
        # compiled script calling function 5 (!ChangePassword).
        ev_name = c.text()
        c.take(8)
        c.take(4)                                # -1 word
        compiled_len = c.u32()
        if compiled_len > 65536:
            raise ValueError(f"button event compiled len {compiled_len}")
        c.take(4)                                # zero word
        compiled = c.take(compiled_len)
        c.take(12)                               # zero padding
        d["event"] = dict(name=ev_name, compiled=compiled)
    d["caption_words"] = [c.u32(), c.u32()]
    d["caption"] = c.text()
    d["align"] = [c.u32(), c.u32()]
    piclen = c.u32()
    if piclen == 1:
        pname = c.text()
        d["pic"] = (pictures or {}).get(pname, b"") if pname else b""
    else:
        d["pic"] = c.take(piclen) if piclen else b""
    c.take(1)
    d["font_pairs"] = _parse_font_descriptor(c)
    d["action_words"] = [c.u32(), c.u32()]
    d["enabled"] = c.text()
    d["invert"] = c.u32()
    d["script"] = c.text()
    d["compiled"] = c.take(c.u32())
    d["safety"] = c.take(4)
    d["anim"] = c.take(d["safety"][0])
    n = c.u32(); d["action_texts"] = [c.text() for _ in range(n)]
    n = c.u32(); d["action_ids"] = [c.u32() for _ in range(n)]
    n = c.u32(); d["action_modes"] = [c.u32() for _ in range(n)]
    d["metalen"] = c.u32()
    d["words"] = [c.u32() for _ in range(18)]
    d["props_caption"] = c.text()
    c.take(1)
    d["props_font_pairs"] = _parse_font_descriptor(c)
    ppiclen = c.u32()
    if ppiclen == 1:
        ppname = c.text()
        d["props_pic"] = (pictures or {}).get(ppname, b"") if ppname else b""
    else:
        d["props_pic"] = c.take(ppiclen) if ppiclen else b""
    d["paw"] = [c.u32(), c.u32()]
    d["down"] = c.text()
    pos_after_down = c.pos

    def _parse_button_tail(read_up):
        c.pos = pos_after_down
        up_val = c.text() if read_up else ""
        params = [c.u32() for _ in range(5)]
        arrays = []
        for strings in (False, True, False, True, False, False):
            n = c.u32()
            arrays.append([c.text() if strings else c.u32() for _ in range(n)])
        press = c.text()
        preserved = c.text()
        rest_arrays = [c.take(c.u32()) for _ in range(3)]
        trailer = payload[c.pos:]
        if len(trailer) != 8:
            raise ValueError(f"button trailer {len(trailer)} bytes")
        return up_val, params, arrays, press, preserved, rest_arrays, trailer

    try:
        (d["up"], d["params"], d["arrays"], d["press"],
         d["preserved"], d["rest_arrays"], d["trailer"]) = _parse_button_tail(bool(ppiclen))
    except (ValueError, UnicodeDecodeError):
        if ppiclen:
            raise
        (d["up"], d["params"], d["arrays"], d["press"],
         d["preserved"], d["rest_arrays"], d["trailer"]) = _parse_button_tail(True)
    d["hold"] = struct.unpack_from("<H", d["trailer"], 5)[0]
    d["tail_flag"] = d["trailer"][7]
    return d


def classify_button(d, fonts=None):
    causes = []
    if d["pic"][:2] == b"VE":
        causes.append("picture_vect_main")
    elif d["pic"]:
        causes.append("picture_raw_main")
    if d["props_pic"][:2] == b"VE":
        causes.append("picture_vect_props")
    elif d["props_pic"]:
        causes.append("picture_raw_props")
    if d["anim"]:
        causes.append("animation")
    if d["event"]:
        causes.append("event_dispatch")
    if d["script"] or d["compiled"]:
        causes.append("script_main")
    if d["down"] or d["up"]:
        causes.append("script_down_up")
    if d["press"]:
        causes.append("script_press")
    if any(d["rest_arrays"]):
        causes.append("compiled_press")
    if d["hold"] or d["tail_flag"]:
        causes.append("hold_confirm")
    if len(d["font_pairs"]) > 1:
        h = [struct.unpack_from("<i", _font_entry(f, fonts)[0], 0)[0]
             for _, f in d["font_pairs"][:2]]
        causes.append("font_two_lang" if h[0] != h[1] else "font_one_lang")
    if d["flag"] or d["ext"]:
        causes.append("style_ext_flags")
    return causes or ["simple"]


def _event_section(event, meta_word3=b"\x01\x01\x00\x00",
                   variables=None, functions=None, window_names=None):
    if not event:
        return write_count(0)
    # Editor form (proven byte-for-byte on the sample button): count,
    # class marker/name, compiled length + 00 00 + compiled bytes
    # verbatim + 00 00 + metadata word3, event name, 4 zero bytes,
    # empty text, -1 word, script source decompiled from the compiled
    # bytes, 00 00.  Unknown bytecode keeps an empty script text.
    compiled = event["compiled"]
    script = decompile_event_script(
        compiled, variables, functions, window_names)
    return (write_count(1) + b"\xff\xff\x00\x00" + struct.pack("<H", 14)
            + b"CEventDispatch"
            + struct.pack("<I", len(compiled)) + b"\x00\x00" + compiled
            + b"\x00\x00" + meta_word3
            + editor_text(event["name"]) + b"\x00" * 4
            + editor_text("") + struct.pack("<i", -1)
            + editor_text(script) + b"\x00\x00")


def rebuild_button(payload, fonts=None, pictures=None,
                   variables=None, functions=None, window_names=None):
    d = parse_button_runtime(payload, pictures=pictures)
    main_pic_seg = picture_segment(
        d["pic"], "main", fonts, variables, functions, window_names)
    props_pic_seg = picture_segment(
        d["props_pic"], "props", fonts, variables, functions, window_names)
    has_main_pic = (main_pic_seg != struct.pack("<3I", 3, 0, 0))
    has_props_pic = bool(props_pic_seg)
    words = list(d["words"])
    if not has_main_pic:
        words[0] = 0
        if d["words"][0] != 0:
            words[1] = 12632256
            words[8] = 1
            words[9] = 1
    if not has_props_pic:
        words[16] = 0
        if d["words"][16] != 0:
            words[6] = 10526880
            words[10] = 1
            words[11] = 1
    props = struct.pack("<18I", *[w & 0xFFFFFFFF for w in words])
    props += editor_text(d["props_caption"])
    props += editor_font_map(d["props_font_pairs"], fonts)
    props += props_pic_seg
    props += struct.pack("<2I", *d["paw"])
    props += editor_text(d["down"]) + editor_text(d["up"])
    props += struct.pack("<5I", *[p & 0xFFFFFFFF for p in d["params"]])
    for strings, values in zip((False, True, False, True, False, False), d["arrays"]):
        props += text_array(values) if strings else int_array(values)
    props += editor_text(d["press"]) + editor_text(d["preserved"])
    for raw in d["rest_arrays"]:
        props += byte_array(raw)
    metadata = (_event_section(d["event"], d["meta16"][12:16],
                               variables, functions, window_names)
                + d["meta16"][:8]
                + byte_array(byte_array(props) + byte_array(b"")))
    out = _common_prefix(VERSION_FLOAT_5027, d["flag"], d["ext"], d["rpb"], d["base"])
    out += editor_text(d["name"]) + byte_array(metadata) + byte_array(d["anim"])
    out += text_array(d["action_texts"]) + int_array(d["action_ids"]) + int_array(d["action_modes"])
    out += struct.pack("<2I", *d["caption_words"]) + editor_text(d["caption"])
    out += struct.pack("<2I", *d["align"])
    out += main_pic_seg
    out += editor_font_map(d["font_pairs"], fonts)
    out += struct.pack("<2I", *d["action_words"])
    out += editor_text(d["enabled"]) + struct.pack("<I", d["invert"])
    out += editor_text(d["script"]) + byte_array(d["compiled"])
    out += b"\x00" + struct.pack("<2H", d["hold"], CONFIRM_DEFAULT) + bytes([d["tail_flag"]])
    return out


convert_button = rebuild_button


# ------------------------------------------------------------------- 0x5028

# State tag is two equal u16s: 01 00 01 00 in 34/35 sample controls,
# 03 00 03 00 for one text state (初始化提示窗口 控件0).  The editor
# stores the same tag after the layer name, so it must be preserved;
# accepting only 01 00 01 00 dumped that state (and the following one)
# into the tail verbatim.
_STATE_TAGS = (b"\x01\x00\x01\x00", b"\x03\x00\x03\x00", b"\x01\x00\x03\x00", b"\x03\x00\x01\x00", b"\x00\x00\x01\x00", b"\x00\x00\x00\x00")


def _state_tag_at(payload, pos):
    return payload[pos:pos + 4] in _STATE_TAGS


def _is_5028_state_at(payload, pos):
    if pos + 24 > len(payload) or not _state_tag_at(payload, pos):
        return False
    nlen = _u32(payload, pos + 20)
    if not (0 < nlen <= 64) or pos + 24 + nlen + 4 > len(payload):
        return False
    try:
        layer = payload[pos + 24:pos + 24 + nlen].decode("utf-8")
    except UnicodeError:
        return False
    return bool(layer) and layer.isprintable() and _u32(payload, pos + 24 + nlen) == 0


def parse_5028_runtime(payload, var_names=None, functions=None, window_names=None):
    """Head words + state blocks + tail (see module doc)."""
    d = _parse_common(payload)
    c = d["cursor"]
    d["meta16"] = c.take(16)
    ev_cnt = struct.unpack_from("<H", d["meta16"], 8)[0]
    d["event_metadata"] = None
    if ev_cnt > 0:
        from part_5030_503c import parse_rt_event_dispatches, _Cursor as _EvCursor
        ev_flag0 = struct.unpack_from("<I", d["meta16"], 12)[0]
        ev_cur = _EvCursor(payload, c.pos)
        d["event_metadata"] = parse_rt_event_dispatches(
            ev_cur, ev_cnt, ev_flag0, var_names, functions, window_names
        )
        c.pos = ev_cur.pos
        anim_cnt = c.u32()
        if anim_cnt != 0:
            raise ValueError(f"0x5028 unexpected anim_cnt={anim_cnt} after events")
    head_start = c.pos
    states = []
    # Head ends at the first state tag; states then follow back to back,
    # each optionally preceded by u32 frame-prefix words.
    pos = -1
    for p in range(head_start, len(payload) - 28):
        if _is_5028_state_at(payload, p):
            pos = p
            break
    if pos < 0:
        raise ValueError("0x5028: no state block")
    d["head"] = payload[head_start:pos]
    c.pos = pos
    while _is_5028_state_at(payload, c.pos):
        tag = c.take(4)
        dims = [c.u32() for _ in range(4)]
        layer = c.text()
        zero = c.u32()
        save = c.pos
        n = c.u32()
        peek = payload[c.pos:c.pos + 8]
        if (peek[:3] == b"\xff\xd8\xff" or peek[:8] == b"\x89PNG\r\n\x1a\n"
                or peek[:2] == b"BM" or peek[:2] == b"VS"):
            states.append(dict(kind="image", tag=tag, dims=dims, layer=layer,
                               zero=zero, image=c.take(n)))
        else:
            c.pos = save
            caption = c.text()
            c.take(1)
            pairs = _parse_font_descriptor(c)
            colours = c.take(28)
            states.append(dict(kind="text", tag=tag, dims=dims, layer=layer,
                               zero=zero, caption=caption, font_pairs=pairs,
                               colours=colours))
        # optional frame prefix words before next state
        for k in range(1, 8):
            if _is_5028_state_at(payload, c.pos + 4 * k):
                states[-1]["next_prefix"] = c.take(4 * k)
                break
    d["states"] = states
    d["tail"] = payload[c.pos:]
    return d


def _5028_state_ed(state, rect, fonts, next_kind=None):
    # Dims are signed (text layers can sit at negative offsets); the
    # editor doubles are the signed values, not the u32 bit pattern.
    dims = struct.unpack("<4i", struct.pack("<4I", *state["dims"]))
    out = editor_text(state["layer"])
    out += state.get("tag", _STATE_TAGS[0]) + b"\x00" * 4
    out += struct.pack("<4i", *dims) + rect
    out += b"".join(struct.pack("<d", float(v)) for v in dims)
    if state["kind"] == "image":
        w, h = _image_dims(state["image"])
        out += struct.pack("<4I", 2, w, h, len(state["image"])) + state["image"]
    else:
        out += editor_text(state["caption"])
        out += editor_font_map(state["font_pairs"], fonts)
        out += state["colours"]
    np = state.get("next_prefix", b"")
    # McgsPro 3.5.2 inserts an 8B (u32=0, COLORREF) pair at np[4:12]:
    #   image->image is 16B (02, 00, COLORREF, 01)
    #   image->text  is 20B (02, 00, COLORREF, n_text_states, 01)
    # Whereas 3.3.6 image->text with an empty image state is 16B:
    #   (02, 00=empty_img_state, n_text_states<64, 01) -> MUST be kept intact!
    if (state["kind"] == "image" and len(np) >= 16 and np[:4] == b"\x02\x00\x00\x00"
            and (next_kind == "image" or len(np) >= 20 or _u32(np, 8) >= 256)):
        np = np[:4] + np[12:]
    out += np
    return out


def _parse_5028_tail_body(tail, var_names=None, functions=None, window_names=None):
    c = Cursor(tail)
    bindings = []
    for _ in range(2):
        name = c.text()
        bindings.append((name, c.take(16)))
    seg = tail[c.pos:]
    if len(seg) < 36:
        raise ValueError(f"0x5028 tail segment {len(seg)} bytes")
    compiled_len = _u32(seg, 32)
    if len(seg) != 36 + compiled_len + 14:
        raise ValueError(
            f"0x5028 tail segment {len(seg)} bytes, compiled_len "
            f"{compiled_len} does not account for it")
    expr = ""
    if compiled_len:
        if var_names:
            try:
                from mcgs_script import decompile_expression
                expr = decompile_expression(
                    seg[36:36 + compiled_len], var_names,
                    functions, window_names)
            except Exception:
                expr = ""
    out = bytearray()
    for name, words in bindings:
        out += editor_text(name) + words
    out += struct.pack("<I", 1 if bindings[0][0] == bindings[1][0] else 0)
    out += seg[:28]                       # A, B, f1, f2, 0, 5, 1
    out += struct.pack("<2I", 0, 1)
    out += editor_text(expr)
    out += seg[36 + compiled_len:36 + compiled_len + 10]
    return bytes(out)


def _5028_tail_ed(tail, var_names=None, functions=None, window_names=None):
    """Runtime tail -> editor tail (with fallback for trailing state-footer prefix)."""
    try:
        return _parse_5028_tail_body(tail, var_names, functions, window_names)
    except (ValueError, UnicodeDecodeError) as first_exc:
        # Some multi-state 0x5028 controls carry a trailing state footer after
        # the last state before the two variable bindings:
        # - 16B image state footer starting with 02 00 00 00 (trimmed to 8B in editor)
        # - 4B zero word after a text state
        candidates = []
        if len(tail) > 16 and tail[:4] == b"\x02\x00\x00\x00":
            candidates.append((16, tail[:4] + tail[12:16]))
        if len(tail) > 4 and tail[:4] == b"\x00\x00\x00\x00":
            candidates.append((4, b"\x00\x00\x00\x00"))
        for skip, ed_prefix in candidates:
            try:
                return ed_prefix + _parse_5028_tail_body(
                    tail[skip:], var_names, functions, window_names
                )
            except (ValueError, UnicodeDecodeError):
                continue
        raise first_exc


def rebuild_5028(payload, fonts=None, var_names=None,
                 functions=None, window_names=None):
    d = parse_5028_runtime(payload, var_names, functions, window_names)
    rect = d["rpb"][:16]
    out = _common_prefix(VERSION_FLOAT_5028, d["flag"], d["ext"], d["rpb"], d["base"])
    # Metadata envelope is the universal write_count(12) + 00 00 +
    # meta16[:10] (14 bytes, as in 0x5008/0x502a/0x5033/0x503d).
    # Emitting u32(12) + full meta16 (20 bytes) shifted every following
    # field by 6 bytes and made McgsPro report 数据读取失败 for every
    # 0x5028 control.
    if d["event_metadata"] is not None:
        out += editor_text(d["name"]) + d["event_metadata"]
    else:
        out += editor_text(d["name"]) + write_count(12) + b"\x00\x00" + d["meta16"][:10]
    out += d["head"]
    states = d["states"]
    for si, state in enumerate(states):
        nxt_kind = states[si + 1]["kind"] if si + 1 < len(states) else None
        out += _5028_state_ed(state, rect, fonts, next_kind=nxt_kind)
    out += _5028_tail_ed(d["tail"], var_names, functions, window_names)
    return out


convert_5028 = rebuild_5028
