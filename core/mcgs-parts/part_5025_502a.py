#!/usr/bin/env python3
"""Semantic rebuilders for MCGS control types 0x5025 and 0x502a.

Reverse-engineered from the supplied McgsPro 3.3.6 sample (41 windows,
247 runtime 0x5025 + 134 runtime 0x502a, matched against the editor
WndUser lbObjects after flattening 0x503a groups recursively; flattened
editor counts equal runtime counts for every control type).

0x5025 -- input box (numeric/string entry bound to one variable)
-----------------------------------------------------------------
Runtime payload:
  header 9B: version u32 (low byte 11; top byte carries editor style
             high byte), style u32 (0), flag byte (<<24 = editor word2)
  rect+pen+brush 48B, anim u16 (0), base 2B (00 80), name text
  placeholder 20B: metadata id 8B (zero normally; non-zero when the
             control carries the embedded draw-cell object, see below)
             + 12 zero bytes
  head 6 words: colour (0x00ffffff), mode (2 plain / 0 with embedded
             object), 1, 1, variable id, data type (1 int / 2 float /
             3 string-IP in the sample)
  variable name text (UTF-8, length-prefixed)
  range 16B: max f32, min f32, 0, 0   (default +-1e10; also 100/0,
             100/1, 5/1 in the sample) + 1 separator zero byte
  font descriptor: count + (language, font id) pairs, ids resolved
             through language_font
  words: 0, 0, 0, 4, -1, 0, 0
  unit block: 1, 1, visible?, -1/0, 0, unit text, 1, 0, flag, 3/2/1/0,
             0, then 12 zero bytes -- or, for the 12 IP/production
             inputs, a 217-byte compiled embedded-object record.
             The unit text is usually "\\x07<id>", a multi-language
             string reference (10383 -> "mm/s", 10382 -> "mm",
             10384 -> "ms", 10747 -> "S" in language_0/1); it is stored
             identically in runtime and editor, so no expression source
             is lost here.  Plain text ("mm") also occurs.
Editor payload:
  common envelope (version float 325.1, style 0x100 | flag<<16, word2,
  link text "", rect+pen+brush, anim, base, name)
  metadata byte-array: write_count(0) + id 8B + byte-array(
      byte-array(props) + byte-array(""))
    where props = unit block + editor_text("") + (6 zero bytes, or the
    editor form of the embedded object)
  main: 6 zero bytes + head + editor_text(variable) + range 16B +
    editor_text("") + 9 zero bytes + font array + 0,0,4,editor_text(""),
    0,0 + unit block (unit as editor_text) + editor_text("") +
    (6 zero bytes, or embedded object)
  Font array entries are (language, LOGFONT 28B, face editor_text).
  The compiler expands a single editor font into both languages by
  pairing it with the same-size Times counterpart in language_font;
  when the runtime pair is exactly such a counterpart pair the editor
  stored one entry, otherwise it stored both.  That rule reproduces
  all 247 sample controls byte-for-byte.
  Embedded object (12/247): a CDrawCell group (one 0x5004 shape child)
  used as the input background.  Runtime keeps a compiled "VE" record
  (size, hash bytes, group rect/pen/brush, child body/name/id); the
  editor form adds a 9x9 BMP thumbnail stub (header only, no pixels),
  a "VECT" header (runtime size, runtime record length, constant 0x57)
  and "CDrawCell" class name, and re-wraps the group/child in editor
  record form.  The BMP stub and VECT/CDrawCell header are editor-only
  defaults; everything else is taken from the runtime record.  With
  that template all 12 also rebuild byte-for-byte.  The runtime hash
  bytes in the VE record have no editor counterpart and are dropped.

0x502a -- multi-state display (image + text per state)
------------------------------------------------------
Runtime payload:
  header 9B (version 11), rect+pen+brush, anim, base, name
  metadata id 12B (constant ae321401 f6070000 00000000 in the sample)
  head: 0, state count N, 0, thresholds f32[N-1] (1.0 for N=2;
        1,2,3,4,5 for the one N=6 sample), N, 2, hash, 2, hash,
        then a pre-record segment (word N for N=2; 8 zero words + N
        for N=6) -- carried verbatim, its inner meaning is not needed
  N image records, then N text records, separated by marker words
  (2 between images, (2, N) image->text, 1 between texts):
    record: type 1, flags (0x00010001, once 0x00010003),
            geometry 4 x i32 (x, y, w, h; image w/h = control rect),
            name text ("图像0" / "文本0"), 0,
            image: PNG length + PNG scaled to geometry size
            text:  label text (usually "\\x07<id>" language reference,
                   e.g. 10665 -> "0", 10666 -> "1", 10736 -> "OK"),
                   0 separator, font descriptor pairs,
                   tail 6 words (colour, 0, 0x55555500, 0, 0x00550000, 0)
  tail: 1, mode (0/1), binding variable name text, index word
        (station index 0..8 in the sample) + 20 zero bytes
Editor payload:
  common envelope (version float 325.111, style 0, rect+pen+brush,
  anim, base, name), metadata count(12) + 0000 + id 8B + 0000,
  head without its first zero word, then each record as:
    type 1, editor_text(name), flags, 0, geometry, control rect,
    geometry as 4 x f64,
    image: 2, original w, original h, PNG length, original PNG
    text:  editor_text(label), 0, font array (all descriptor pairs,
           unlike 0x5025), tail 6 words
  marker words verbatim, tail: 1, mode, editor_text(variable),
  index word + 12 zero bytes, editor_text(""), 4 zero bytes.
  Editor-only loss: the original-resolution PNG.  Runtime PNGs are
  scaled to the geometry size (e.g. editor 227x106 -> runtime 33x32),
  so the original pixels cannot be recovered.  Safe default used
  here: keep the runtime PNG and declare its IHDR size as the
  original size -- display-identical, and recompiling reproduces the
  runtime image.  (The one N=6 control's PNGs were not scaled, so
  those 6 image records rebuild byte-for-byte.)  One sample text
  record's editor geometry (21,2,79,36) also differs from runtime
  (15,2,86,36); runtime geometry is kept.

Integration (coordinator): in mcgs-window-convert.py convert_control(),
dispatch before the legacy envelope fallback:
    if kind == 0x5025: return rebuild_5025(payload, fonts)
    if kind == 0x502a: return rebuild_502a(payload, fonts)
fonts is the dict from load_fonts(objects_dir):
{font_id: (LOGFONT 28 bytes, face name)}.

Self-test:
  python part_5025_502a.py <objects_dir> <wnduser_dir>
reports byte-exact / size-match / semantic-exact counts per type.
Semantic-exact for 0x502a means identical to the editor payload
outside the image original-size/PNG segments.  49 of the 134 sample
0x502a controls sit inside 0x503a groups, where the editor rect (and,
in one window, record geometry/rect/doubles) is in group-local scaled
coordinates while runtime values are absolute; the rebuild emits the
runtime (absolute) values, so check() also masks those bytes when
comparing -- placing rebuilt controls back into groups, with the
group transform applied, is the coordinator's group-reconstruction
step.
"""
import struct
import sys
from pathlib import Path

# --- reuse parser/envelope/font helpers from the existing converter ---
try:
    import importlib.util as _ilu
    _conv_path = Path(__file__).resolve().parent.parent / "mcgs-window-convert.py"
    _spec = _ilu.spec_from_file_location("mcgs_window_convert", _conv_path)
    _conv = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(_conv)
    editor_text = _conv.editor_text
    byte_array = _conv.byte_array
    write_count = _conv.write_count
    load_fonts = _conv.load_fonts
    FACE_LOCALIZED = _conv.FACE_LOCALIZED
    DEFAULT_FONTS = _conv.DEFAULT_FONTS
    parse_runtime = _conv.parse_runtime
    editor_controls = _conv.editor_controls
except Exception:  # standalone fallback, same wire formats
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

    FACE_LOCALIZED = {"Microsoft YaHei": "微软雅黑", "SimSun": "宋体",
                      "NSimSun": "新宋体", "SimHei": "黑体",
                      "KaiTi": "楷体", "FangSong": "仿宋",
                      "Microsoft JhengHei": "微軟正黑體"}
    DEFAULT_FONTS = {16: (bytes.fromhex(
        "f2ffffff000000000000000000000000900100000000008603020122"),
        "Microsoft YaHei")}
    load_fonts = parse_runtime = editor_controls = None


def _font_entry(lang, font_id, fonts):
    logfont, face = fonts.get(font_id, DEFAULT_FONTS[16])
    face = FACE_LOCALIZED.get(face, face)
    return struct.pack("<I", lang) + logfont + editor_text(face)


def _common_runtime(payload):
    """version/style/flag header, rect+pen+brush, anim, base, name."""
    if len(payload) < 65:
        raise ValueError("control payload too short")
    version, style = struct.unpack_from("<2I", payload, 0)
    flag = payload[8]
    start = 21 if (len(payload) >= 77 and payload[2] == 1 and payload[8] in (0, 0x80)) else 9
    rect_pen_brush = payload[start:start + 48]
    anim = struct.unpack_from("<H", payload, start + 48)[0]
    base = payload[start + 50:start + 52]
    n = struct.unpack_from("<I", payload, start + 52)[0]
    name = payload[start + 56:start + 56 + n].decode("utf-8")
    return dict(version=version, style=style, flag=flag,
                rect_pen_brush=rect_pen_brush, anim=anim, base=base,
                name=name, pos=start + 56 + n)


def _text_at(buf, pos):
    n = struct.unpack_from("<I", buf, pos)[0]
    return buf[pos + 4:pos + 4 + n].decode("utf-8"), pos + 4 + n


def _font_descriptor(buf, pos):
    count = struct.unpack_from("<I", buf, pos)[0]
    pos += 4
    pairs = [struct.unpack_from("<2I", buf, pos + i * 8)
             for i in range(count)]
    return pairs, pos + 8 * count


# ---------------------------------------------------------------- 0x5025

def parse_5025(payload):
    """Parse a runtime 0x5025 input-box payload into semantic fields."""
    c = _common_runtime(payload)
    pos = c["pos"]
    placeholder = payload[pos:pos + 20]
    pos += 20
    head = struct.unpack_from("<6I", payload, pos)
    pos += 24
    variable, pos = _text_at(payload, pos)
    range_raw = payload[pos:pos + 16]          # max, min, 0, 0 (f32)
    pos += 17                                   # + separator zero byte
    font_pairs, pos = _font_descriptor(payload, pos)
    expr_len = struct.unpack_from("<I", payload, pos)[0]
    pos += 4
    compiled_expr = payload[pos:pos + expr_len]
    pos += expr_len
    words = (0,) + struct.unpack_from("<6I", payload, pos)
    pos += 24
    unit_words = struct.unpack_from("<5I", payload, pos)
    pos += 20
    unit, pos = _text_at(payload, pos)
    unit_tail = struct.unpack_from("<5I", payload, pos)
    pos += 20
    rest = payload[pos:]
    if len(rest) not in (12, 16, 217) or (
            len(rest) in (12, 16) and rest.strip(b"\x00")):
        raise ValueError(f"0x5025 unknown tail length {len(rest)}")
    return dict(common=c, metadata_id=placeholder[:8], head=head,
                variable=variable,
                range_max=struct.unpack_from("<f", range_raw, 0)[0],
                range_min=struct.unpack_from("<f", range_raw, 4)[0],
                range_raw=range_raw, font_pairs=font_pairs,
                compiled_expr=compiled_expr, words=words,
                unit_words=unit_words, unit=unit, unit_tail=unit_tail,
                embedded=rest if len(rest) == 217 else None)


def _5025_font_entries(font_pairs, fonts):
    """Drop the compiler-generated language-1 counterpart, if present.

    A counterpart pair has identical LOGFONTs except the charset byte
    (offset 23) and pitch/family byte (offset 27) -- e.g. YaHei/Times
    at the same size.  Explicitly-set second fonts differ elsewhere
    and are kept.
    """
    if len(font_pairs) == 2:
        (lang0, id0), (lang1, id1) = font_pairs
        if lang0 == 0 and lang1 == 1 and id0 in fonts and id1 in fonts:
            lf0, lf1 = fonts[id0][0], fonts[id1][0]
            diff = {i for i in range(28) if lf0[i] != lf1[i]}
            if diff <= {23, 27}:
                return font_pairs[:1]
    return font_pairs


def _5025_embedded_editor(rest):
    """Compiled VE record (217B) -> editor CDrawCell object (328B)."""
    if len(rest) != 217 or rest[:8] != b"\x00" * 8 or rest[12:14] != b"VE":
        raise ValueError("0x5025 unknown embedded-object record")
    size = struct.unpack_from("<I", rest, 8)[0]
    # Editor-only 9x9 BMP thumbnail stub (header only, no pixel data).
    bmp = (b"BM" + struct.pack("<IHHI", 306, 0, 0, 54)
           + struct.pack("<IiiHHIIiiII", 40, 9, 9, 1, 24, 0, 252, 0, 0, 0, 0))
    out = struct.pack("<5I", 0, 16, 9, 9, 306) + bmp
    out += (b"VECT" + struct.pack("<3I", size, len(rest), 0x57)
            + bytes.fromhex("0100ffff00000900") + b"CDrawCell")
    out += struct.pack("<f", 317.1)             # group version
    out += rest[35:94]                          # zeros + rect/pen/brush
    out += b"\x00\x00" + rest[94:95] + editor_text("") + b"\x0c"
    out += rest[96:109]                         # group metadata id etc.
    out += rest[115:123]                        # child count + type 0x5004
    out += b"\x5a\x00" + bytes.fromhex("0000803f")  # child size + version
    out += rest[126:184]                        # child body
    out += b"\x00\x00" + rest[184:186]          # base
    name_len = rest[186]
    child_name = rest[190:190 + name_len].decode("utf-8")
    out += editor_text(child_name) + b"\x0c" + rest[187:190]
    out += rest[197:217] + b"\x00" * 27
    if len(out) != 328:
        raise ValueError(f"0x5025 embedded rebuild size {len(out)}")
    return out


def rebuild_5025(payload, fonts=None, var_names=None,
                 functions=None, window_names=None):
    """Runtime 0x5025 payload -> editor payload (byte-exact on sample)."""
    fonts = fonts or DEFAULT_FONTS
    f = parse_5025(payload)
    c = f["common"]
    expr = ""
    if f.get("compiled_expr") and var_names:
        try:
            from mcgs_script import decompile_expression
            expr = decompile_expression(
                f["compiled_expr"], var_names, functions, window_names)
        except Exception:
            expr = ""
    unit_block = (b"".join(struct.pack("<I", w) for w in f["unit_words"])
                  + editor_text(f["unit"])
                  + b"".join(struct.pack("<I", w) for w in f["unit_tail"]))
    extra = (_5025_embedded_editor(f["embedded"]) if f["embedded"]
             else b"\x00" * 6)
    props = unit_block + editor_text("") + extra
    metadata = (write_count(0) + f["metadata_id"]
                + byte_array(byte_array(props) + byte_array(b"")))
    entries = _5025_font_entries(f["font_pairs"], fonts)
    font_array = struct.pack("<I", len(entries)) + b"".join(
        _font_entry(lang, fid, fonts) for lang, fid in entries)
    words = f["words"]
    main = b"\x00" * 6
    main += b"".join(struct.pack("<I", w) for w in f["head"])
    main += editor_text(f["variable"]) + f["range_raw"]
    main += editor_text(expr) + b"\x00" * 9 + font_array
    main += struct.pack("<2I", words[0], words[1])
    main += struct.pack("<I", words[3]) + editor_text("")
    main += struct.pack("<2I", words[5], words[6])
    main += unit_block + editor_text("") + extra
    style_idx = c["version"] >> 24
    if style_idx > 3:
        # Style giao diện > 3 (vd style=9 chỉ có từ McgsPro 3.5.2) làm 3.3.6 báo
        # '数据读取失败,数据可能已损坏' -> hạ về style chuẩn 0 để mở chạy được trên
        # cả 3.3.6 lẫn 3.5.2 (giữ nguyên 100% vị trí, kích thước, biến và logic).
        print(f"STYLE_DOWNGRADED: 0x5025|{style_idx}|0|{c['name']}", flush=True)
        style_idx = 0
    style = 0x100 | (style_idx << 16)
    out = struct.pack("<f", 325.1)
    out += struct.pack("<2I", style, c["flag"] << 24)
    out += b"\x00" * 8 + editor_text("") + c["rect_pen_brush"]
    out += struct.pack("<H", 0) + b"\x00\x00" + c["base"]
    out += editor_text(c["name"]) + byte_array(metadata) + main
    return out


# ---------------------------------------------------------------- 0x502a

def _is_502a_image(data):
    return (data[:8] == b"\x89PNG\r\n\x1a\n"
            or data[:3] == b"\xff\xd8\xff"
            or data[:2] == b"BM")


def _is_502a_record_at(payload, pos):
    if pos + 32 > len(payload):
        return False
    typ, flags = struct.unpack_from("<2I", payload, pos)
    if typ != 1 or flags not in (0x00010001, 0x00030003):
        return False
    nlen = struct.unpack_from("<I", payload, pos + 24)[0]
    if not (0 < nlen <= 32) or pos + 28 + nlen + 4 > len(payload):
        return False
    try:
        name = payload[pos + 28:pos + 28 + nlen].decode("utf-8")
    except UnicodeError:
        return False
    return ((name.startswith("图像") or name.startswith("文本"))
            and struct.unpack_from("<I", payload, pos + 28 + nlen)[0] == 0)


def _parse_502a_record(payload, pos):
    typ, flags = struct.unpack_from("<2I", payload, pos)
    pos += 8
    geometry = struct.unpack_from("<4i", payload, pos)
    pos += 16
    name, pos = _text_at(payload, pos)
    zero = struct.unpack_from("<I", payload, pos)[0]
    pos += 4
    if name.startswith("图像"):
        plen = struct.unpack_from("<I", payload, pos)[0]
        pos += 4
        img = payload[pos:pos + plen]
        pos += plen
        if not _is_502a_image(img):
            raise ValueError("0x502a image record without PNG/JPEG/BMP")
        return pos, dict(kind="image", type=typ, flags=flags,
                         geometry=geometry, name=name, zero=zero, png=img)
    label, pos = _text_at(payload, pos)
    pos += 1                                    # separator zero byte
    font_pairs, pos = _font_descriptor(payload, pos)
    tail = struct.unpack_from("<6I", payload, pos)
    pos += 24
    return pos, dict(kind="text", type=typ, flags=flags,
                     geometry=geometry, name=name, zero=zero, label=label,
                     font_pairs=font_pairs, tail=tail)


def parse_502a(payload):
    """Parse a runtime 0x502a multi-state-display payload."""
    c = _common_runtime(payload)
    pos = c["pos"]
    metadata_id = payload[pos:pos + 12]
    pos += 12
    head_start = pos
    _zero, states, _zero2 = struct.unpack_from("<3I", payload, pos)
    pos += 12
    thresholds = [struct.unpack_from("<f", payload, pos + i * 4)[0]
                  for i in range(states - 1)]
    pos += 4 * (states - 1)
    # Head segment up to the first image (or text-only) record.
    first = None
    has_images = True
    for marker_name in ("图像0".encode(), "文本0".encode()):
        for i in range(pos, len(payload) - 35):
            if struct.unpack_from("<I", payload, i)[0] == 1:
                nlen = struct.unpack_from("<I", payload, i + 24)[0]
                if (nlen == len(marker_name)
                        and payload[i + 28:i + 28 + nlen] == marker_name):
                    first = i
                    has_images = (marker_name == "图像0".encode())
                    break
        if first is not None:
            break
    if first is None:
        raise ValueError("0x502a first image/text record not found")
    head = payload[head_start:first]
    pos = first
    def _parse_502a_records_fixed(start_pos):
        p = start_pos
        record_count = 2 * states if has_images else states
        recs, mks = [], []
        for k in range(record_count):
            p, record = _parse_502a_record(payload, p)
            recs.append(record)
            if k < record_count - 1:
                sep_words = None
                for m in range(1, 8):
                    if _is_502a_record_at(payload, p + 4 * m):
                        sep_words = struct.unpack_from(f"<{m}I", payload, p)
                        p += 4 * m
                        break
                if sep_words is None:
                    count = 2 if (has_images and k == states - 1) else 1
                    sep_words = struct.unpack_from(f"<{count}I", payload, p)
                    p += 4 * count
                mks.append(sep_words)
        ma, mb = struct.unpack_from("<2I", payload, p)
        var, p = _text_at(payload, p + 8)
        trest = payload[p:]
        if len(trest) != 24:
            raise ValueError(f"0x502a unknown tail length {len(trest)}")
        return recs, mks, ma, mb, var, trest

    def _parse_502a_records_dynamic(start_pos):
        p = start_pos
        recs, mks = [], []
        while _is_502a_record_at(payload, p):
            p, record = _parse_502a_record(payload, p)
            recs.append(record)
            found_next = False
            for m in range(1, 10):
                if _is_502a_record_at(payload, p + 4 * m):
                    mks.append(struct.unpack_from(f"<{m}I", payload, p))
                    p += 4 * m
                    found_next = True
                    break
            if not found_next:
                break
        if not recs:
            raise ValueError("0x502a dynamic parse found 0 records")
        # Try 0..5 trailing separator words after last record before (mode_a, mode_b, variable, 24B)
        for tm in range(0, 6):
            tp = p + 4 * tm
            if tp + 12 + 24 > len(payload):
                continue
            try:
                ma, mb = struct.unpack_from("<2I", payload, tp)
                var, vp = _text_at(payload, tp + 8)
            except (ValueError, UnicodeDecodeError, struct.error):
                continue
            if vp + 24 == len(payload) and all(ch.isprintable() for ch in var):
                if tm > 0:
                    mks.append(struct.unpack_from(f"<{tm}I", payload, p))
                return recs, mks, ma, mb, var, payload[vp:]
        raise ValueError(f"0x502a dynamic tail mismatch at {p}/{len(payload)}")

    try:
        records, markers, mode_a, mode_b, variable, tail_rest = _parse_502a_records_fixed(pos)
    except (ValueError, UnicodeDecodeError, struct.error):
        records, markers, mode_a, mode_b, variable, tail_rest = _parse_502a_records_dynamic(pos)
    return dict(common=c, metadata_id=metadata_id, states=states,
                thresholds=thresholds, head=head, records=records,
                markers=markers, mode=(mode_a, mode_b), variable=variable,
                tail_rest=tail_rest)


def _image_size(data):
    if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        return struct.unpack_from(">2I", data, 16)
    if data[:3] == b"\xff\xd8\xff":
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
        return 0, 0
    if data[:2] == b"BM" and len(data) >= 26:
        w, h = struct.unpack_from("<2i", data, 18)
        return abs(w), abs(h)
    raise ValueError("0x502a image without valid PNG/JPEG/BMP header")


def rebuild_502a(payload, fonts=None):
    """Runtime 0x502a payload -> editor payload.

    Identical to the editor payload except each image's original
    size/PNG segment: the runtime (scaled) PNG is kept and its IHDR
    size declared as the original size, since the editor's
    original-resolution PNG is not present in runtime.
    """
    fonts = fonts or DEFAULT_FONTS
    f = parse_502a(payload)
    c = f["common"]
    rect = c["rect_pen_brush"][:16]
    out = struct.pack("<f", 325.111) + struct.pack("<2I", 0, 0)
    out += c["rect_pen_brush"]
    out += struct.pack("<H", 0) + b"\x00\x00" + c["base"]
    out += editor_text(c["name"])
    out += struct.pack("<H", 12) + b"\x00\x00" + f["metadata_id"][:8] + b"\x00\x00"
    out += f["head"][4:]                        # drop first zero word
    for k, record in enumerate(f["records"]):
        out += struct.pack("<I", record["type"])
        out += editor_text(record["name"])
        out += struct.pack("<2I", record["flags"], 0)
        out += struct.pack("<4i", *record["geometry"]) + rect
        out += b"".join(struct.pack("<d", float(v))
                        for v in record["geometry"])
        if record["kind"] == "image":
            width, height = _image_size(record["png"])
            out += struct.pack("<3I", 2, width, height)
            out += struct.pack("<I", len(record["png"])) + record["png"]
        else:
            out += editor_text(record["label"]) + b"\x00"
            out += struct.pack("<I", len(record["font_pairs"]))
            out += b"".join(_font_entry(lang, fid, fonts)
                            for lang, fid in record["font_pairs"])
            out += b"".join(struct.pack("<I", w) for w in record["tail"])
        if k < len(f["markers"]):
            m = f["markers"][k]
            if record["kind"] == "image" and len(m) >= 3 and m[0] == 2:
                m = (m[0],) + m[3:]
            out += b"".join(struct.pack("<I", w) for w in m)
    out += struct.pack("<2I", *f["mode"]) + editor_text(f["variable"])
    out += f["tail_rest"][:16] + editor_text("") + b"\x00" * 4
    return out


# ------------------------------------------------------------- self-test

def _editor_common_name(payload):
    pos = 12
    style = struct.unpack_from("<I", payload, 4)[0]
    if style & 0x100:
        pos += 8
        # link editor_text
        n = payload[pos + 3]
        pos += 4 + 2 * (struct.unpack_from("<H", payload, pos + 4)[0]
                        if n == 0xFF else n) + (2 if n == 0xFF else 0)
    rect_pen_brush = payload[pos:pos + 48]
    pos += 48 + 6
    n = payload[pos + 3]
    if n == 0xFF:
        n = struct.unpack_from("<H", payload, pos + 4)[0]
        name = payload[pos + 6:pos + 6 + 2 * n].decode("utf-16le")
        pos += 6 + 2 * n
    else:
        name = payload[pos + 4:pos + 4 + 2 * n].decode("utf-16le")
        pos += 4 + 2 * n
    return name, rect_pen_brush, pos


def flatten_editor_controls(controls):
    """Editor controls with 0x503a groups flattened recursively."""
    out = []
    for kind, payload in controls:
        out.append((kind, payload))
        if kind == 0x503A:
            _name, _rpb, pos = _editor_common_name(payload)
            mlen = struct.unpack_from("<H", payload, pos)[0]
            pos += 2 + mlen
            count = struct.unpack_from("<I", payload, pos)[0]
            pos += 4
            children = []
            for _ in range(count):
                child_kind, size = struct.unpack_from("<IH", payload, pos)
                pos += 6
                if size == 0xFFFF:
                    size = struct.unpack_from("<I", payload, pos)[0]
                    pos += 4
                children.append((child_kind, payload[pos:pos + size]))
                pos += size
            if pos != len(payload):
                raise ValueError("group payload not consumed exactly")
            out.extend(flatten_editor_controls(children))
    return out


def _segments_without_png(buf):
    """Split a payload at PNG blobs, dropping size/PNG segments."""
    segments, pos = [], 0
    while True:
        i = buf.find(b"\x89PNG", pos)
        if i < 0:
            segments.append(buf[pos:])
            return segments
        plen = struct.unpack_from("<I", buf, i - 4)[0]
        segments.append(buf[pos:i - 16])        # drop 2, orig w/h, plen
        pos = i + plen


def _mask_record_geometry(segment):
    """Mask record geometry+rect+doubles (group-scaled in editor)."""
    out = bytearray(segment)
    for name in ("图像0", "文本0"):
        marker = editor_text(name)
        pos = 0
        while True:
            i = segment.find(marker, pos)
            if i < 0:
                break
            start = i + len(marker) + 8       # flags + zero word
            out[start:start + 64] = b"G" * 64
            pos = i + len(marker)
    return bytes(out)


def check(objects_dir, wnduser_dir):
    """Compare rebuilds against editor blobs for all sample windows."""
    if parse_runtime is None:
        raise RuntimeError("mcgs-window-convert.py not found for check()")
    objects_dir, wnduser_dir = Path(objects_dir), Path(wnduser_dir)
    fonts = load_fonts(str(objects_dir))
    rt_files = sorted(p for p in objects_dir.glob("*.bin")
                      if ".raw." not in p.name and 6 <= int(p.name[:2]) <= 46)
    stats = {kind: dict(total=0, byte_exact=0, size_match=0,
                        semantic_exact=0)
             for kind in (0x5025, 0x502A)}
    for idx, rt_file in enumerate(rt_files):
        win = parse_runtime(rt_file.read_bytes())
        editor, _trailer = editor_controls(
            (wnduser_dir / f"{idx:03d}_lbObjects.bin").read_bytes())
        flat = flatten_editor_controls(editor)
        by_key = {}
        for kind, payload in flat:
            if kind in stats:
                name, rpb, _pos = _editor_common_name(payload)
                by_key.setdefault((kind, name), []).append((payload, rpb))
        for kind, _code, payload in win["controls"]:
            if kind not in stats:
                continue
            common = _common_runtime(payload)
            expected, editor_rpb = by_key[(kind, common["name"])].pop(0)
            rebuilt = (rebuild_5025(payload, fonts) if kind == 0x5025
                       else rebuild_502a(payload, fonts))
            s = stats[kind]
            s["total"] += 1
            s["byte_exact"] += rebuilt == expected
            s["size_match"] += len(rebuilt) == len(expected)
            # Mask common rect bytes: grouped editor controls use
            # group-local scaled rects there (record rects stay
            # absolute), runtime/rebuild use absolute rects.
            rect_at = 24 if kind == 0x5025 else 12
            rebuilt_masked = (rebuilt[:rect_at] + b"R" * 16
                              + rebuilt[rect_at + 16:])
            expected_masked = (expected[:rect_at] + b"R" * 16
                               + expected[rect_at + 16:])
            s["semantic_exact"] += (
                [_mask_record_geometry(s)
                 for s in _segments_without_png(rebuilt_masked)]
                == [_mask_record_geometry(s)
                    for s in _segments_without_png(expected_masked)])
    for kind, s in sorted(stats.items()):
        print(f"{kind:#06x}: total={s['total']} "
              f"byte-exact={s['byte_exact']} size-match={s['size_match']} "
              f"semantic-exact(excl. PNG orig/rect)={s['semantic_exact']}")
    return stats


if __name__ == "__main__":
    if len(sys.argv) == 3:
        check(sys.argv[1], sys.argv[2])
    else:
        print(__doc__)
