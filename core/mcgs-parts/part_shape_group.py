#!/usr/bin/env python3
"""Shape (0x5002/0x5004) + group (0x503a) part for the MCGS converter.

Findings this module is built on (41 windows, McgsPro 3.3.6 sample):

Why the old converter scored only 22/535 on 0x5004 and 38/51 on 0x5002
----------------------------------------------------------------------
Two independent causes, neither is an alignment bug:

1. The old --check compared converted controls only against the editor
   *top-level* control set.  Editor top level has 176x 0x5004 and 38x
   0x5002; the other 359 / 13 shapes live inside 0x503a groups
   (479 group children in total; 1870 top-level + 479 children - 37
   groups = 2312 = the runtime control count).  The often-quoted
   "shape top-level exact 60/60" was 38 + 22 exact *hits* mistaken for
   a denominator; top-level shapes are really 214, of which 60 matched.

2. The old converter dropped animations: it always emitted animation
   count 0 and truncated the runtime content to 10 metadata bytes.
   Only animation-free shapes can match that way (25 of 535 0x5004;
   22 of them top-level, hence 22/535).  All 51 0x5002 are
   animation-free, hence 38/51 = exactly the top-level ones.
   495 0x5004 carry one CAniBrush, 15 carry Brush+Pen+Click+Blink.
   The animation payload is *not* lost in runtime: it is present as
   compiled expression bytecode + property words (see schema below)
   and is fully reconstructible given the variable-name table
   (variable id == index in MCGS_DATACENTRE).

Runtime shape record (payload after kind u32 + code u32)
---------------------------------------------------------
code high u16 = version (10) | style << 8     (style 1 seen twice)
payload[0:3]  = 0
payload[3]    = editor second header word (0, or 1 in 3 shapes)
payload[4:7]  = 0
payload[7:55] = rect (4 x i32, absolute) + pen (18) + brush (14),
                byte-identical to editor bytes [12:60] for top-level
                shapes.  For group children the editor rect is
                normalised to 0..10000 relative to the group rect;
                runtime always stores the absolute rect.
then: tail 4 bytes (byte0 = animation mask-ish, byte1 = layer-ish,
      byte2 = 0, byte3 = 0x80), name (u32 len + UTF-8), content:
content[0:12]  metadata source; editor metadata = 00 00 + content[:10]
               (content[10:12] is always 00 00)
content[12:16] animation count u32
content[16:]   animation entries:
  type u32 (0x3001 CAniBlink, 0x3002 CAniBrush, 0x3003 CAniClick,
            0x3008 CAniPen), 0x0a, compiled-expression length u32,
  compiled expression, then per-class property words:
  - Brush/Pen: 24 bytes = u32, u32, float, u32, colour, colour.
    Editor stores the 1st/4th words as u16 (20 bytes total).
  - Blink: 20 bytes, identical in editor.
  - Click: u32 n + n runtime texts + u32 n2 + n2*u32 + u32 n3 +
    n3*u32 + 8 bytes.  Editor: counts as u16, texts as editor_text.

Compiled expression: 20-byte header (u32s 3,0,1,3,0), then stack
tokens, then trailer 47 2c000000 0001:
  0x25 <var id u32>   push variable (id = DATACENTRE index)
  0x11 <i32>          push integer constant
  0x65                '=' operator
  0x74 <u32>          short-circuit jump (OR), no source text
  0x48                'OR' operator
  0x47 <u32> 00 01    end
Observed source forms: ``VAR``, ``VAR=0``, ``A OR B``, empty.
One editor expression has a trailing space (``...=0 ``) that the
bytecode cannot distinguish; that single shape is semantic-exact
but not byte-exact.  Unknown tokens raise UnsupportedExpression
instead of guessing.

Editor shape record
-------------------
float 1.0, style u32, word u32, rect/pen/brush 48, animation count
u16, animation entries (ffff 0000, u16 name len, class name,
float 1.0, editor_text(expression), property words), tail 4,
editor_text(name), u16 12 + 12 metadata bytes.

Group 0x503a
------------
Editor-only.  Runtime contains no group record at all: children are
flattened in place (runtime order == editor depth-first order for
all 2312 controls), with absolute rects.  There is no parent id,
group name, group rect or boundary marker in runtime; the group
rect equals the union of child rects (37/37) but child boundaries
are unrecoverable in general.  Quantified on the 41-window sample
(37 groups, 479 children, sizes 2..78, no nested groups):

- No marker: 0 occurrences of the u32 kind 0x503a in any runtime
  window; control count is the flat count; header words/footer/
  event section carry no group count (same pattern with and
  without groups); group name never appears as a length-prefixed
  runtime string (0/37; MCGS_CTRLDOC holds only window names).
- Strongest candidate, tail byte2 (the u16 after the animation
  field is 0x8000|v, v in {0,1,2,4}): all 479 children have
  v in {1,2}, but so do 16 top-level controls, including a full
  15-control top-level column (Y0_1到Y57_1, pattern 1...12, the
  same as grouped columns) and a background panel adjacent to a
  group (Y1400到Y217).  v=4 occurs on navigation buttons,
  backgrounds and 2 group headers, v=1 on 1 group header: it is a
  per-control layer/visibility property, not a parent encoding.
  Adjacent groups (15 adjacencies) have no separator, so runs of
  v in {1,2} merge them: run-only recovery gets 11/37 groups
  exact (child precision 479/495); the best tested split rule
  (name-number gap / rect separation) reaches only 32/37 exact
  and still invents false groups.
- Name numbering: group name == first-child number - 1 in only
  24/37 groups (copied groups keep stale names); the name gap
  delta==2 marks 13/15 group->group boundaries but also occurs
  3x inside groups and 66x between top-level neighbours.
- Rect geometry: adjacent-rect separation distributions overlap
  (in-group separation >50px in 35/442 adjacencies, group->group
  <=50px in 2/15), so spatial clustering cannot split safely.
- Header fields are unrecoverable even if boundaries were known:
  name (above), word 0/1 (21/16 split, same columns differ across
  windows), 12 metadata bytes (11 distinct values, partly
  uninitialised garbage).  Inventing them also risks name
  collisions with existing controls.

Group header itself is simple: float 317.1, style 0, word 0/1,
union rect + constant pen/brush, anim 0, tail (mostly 00000080),
name, 12 metadata bytes, child count u32, then child records
(kind u32 + size u16 + payload) with rects normalised to
0..10000 against the group rect (editor rounding differs from
round() in 82/479 children; denormalising still returns the exact
runtime rect for 479/479).

Recommended output is therefore flat: every runtime control as a
top-level editor record, in runtime order, shapes converted with
their absolute rect.  That is archive-valid (the lbObjects archive
is just count + kind/size/payload records; shape records of exactly
this schema already occur at top level, including tail byte1 1/2),
preserves z-order, geometry, names and animations, and matches the
flat control count already present in the window trailer.  Only
grouping-as-editing-convenience is lost.  build_group() is provided
for the case boundaries are supplied from elsewhere (manual/heuristic
grouping); note normalised rects are lossy for lines in large groups
(11 of 13 0x5002 children do not round-trip byte-exactly), which is
another reason to prefer flat output.

Integration: in convert_control(), route 0x5002/0x5004 to
convert_shape(kind, code, payload, var_names) where var_names is the
DATACENTRE name list (load_var_names() below, or the coordinator's
own table).  No other converter changes are needed for shapes; the
window record count stays the runtime (flat) count.
"""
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

SHAPE_FIXED_TAIL = {
    0x5002: 0, 0x5003: 16, 0x5004: 0, 0x5005: 8, 0x5006: 0,
    0x500A: 8, 0x500B: 8, 0x500D: 4, 0x500F: 4, 0x5010: 12,
    0x5011: 8, 0x5012: 8, 0x5013: 8, 0x5014: 4, 0x5016: 0,
    0x5019: 8, 0x501A: 8, 0x501C: 0, 0x501D: 0, 0x501E: 0,
    0x501F: 4, 0x5020: 4, 0x5022: 8, 0x5023: 8, 0x5024: 8,
}
SHAPE_KINDS = tuple(sorted(set(SHAPE_FIXED_TAIL) | {0x5007, 0x5017}))
GROUP_KIND = 0x503A
ANIM_CLASSES = {0x3001: "CAniBlink", 0x3002: "CAniBrush",
                0x3003: "CAniClick", 0x3008: "CAniPen",
                0x300B: "CAniVisible"}
GROUP_PEN_BRUSH = bytes.fromhex(
    "010006000000010000000100000000000000010000000000c0c0c00000000000")
EXPR_HEADER = struct.pack("<5I", 3, 0, 1, 3, 0)
EXPR_TRAILER = bytes.fromhex("472c0000000001")
SYSTEM_VARIABLES = {
    -1: "$Year", -2: "$Month", -3: "$Day", -4: "$Hour",
    -5: "$Minute", -6: "$Second", -13: "$username",
}


class UnsupportedExpression(ValueError):
    pass


def editor_text(value):
    payload = value.encode("utf-16le")
    units = len(payload) // 2
    if units < 0xFF:
        return b"\xff\xfe\xff" + bytes([units]) + payload
    return b"\xff\xfe\xff\xff" + struct.pack("<H", units) + payload


def parse_editor_text(buf, pos):
    if buf[pos:pos + 3] != b"\xff\xfe\xff":
        raise ValueError(f"editor_text marker missing at {pos}")
    units = buf[pos + 3]
    pos += 4
    if units == 0xFF:
        units = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
    return buf[pos:pos + 2 * units].decode("utf-16le"), pos + 2 * units


def load_var_names(datacentre):
    """Variable names in DATACENTRE order; index == expression var id."""
    count = struct.unpack_from("<H", datacentre, 5)[0]
    pos = 17
    names = []

    def text(p):
        n = struct.unpack_from("<I", datacentre, p)[0]
        return datacentre[p + 4:p + 4 + n].decode("utf-8"), p + 4 + n

    for _ in range(count):
        name, pos = text(pos)
        _, pos = text(pos)          # note
        _, pos = text(pos)          # unit
        record_start = pos
        kind = struct.unpack_from("<I", datacentre, pos)[0]
        mid_text, mid_end = text(record_start + 36)
        _, initial_end = text(mid_end + 28)
        prefix = datacentre[record_start:initial_end + 24]
        pos = initial_end + 24
        member_count = struct.unpack_from("<I", datacentre, pos)[0]
        pos += 4 + 4 * member_count
        alarm_on = struct.unpack_from("<I", datacentre, pos)[0]
        pos += 4
        if alarm_on:
            alarm_count = struct.unpack_from("<I", datacentre, pos)[0]
            pos += 4
            for _ in range(alarm_count):
                pos += 40
                _, pos = text(pos)
        target_count = struct.unpack_from("<I", datacentre, pos)[0]
        pos += 4
        pointer = (kind != 0xFFFFFFFF
                   and struct.unpack_from("<I", prefix, 24)[0] == 1)
        if pointer:
            for _ in range(target_count):
                _, pos = text(pos)
        else:
            pos += 4 * target_count
        names.append(name)
    if pos != len(datacentre):
        raise ValueError(f"DATACENTRE parsed to {pos}, EOF is {len(datacentre)}")
    return names


def decompile_expression(compiled, var_names, functions=None, window_names=None):
    """Compiled animation expression -> editor source text."""
    if not compiled:
        return ""
    if var_names is None:
        raise UnsupportedExpression("animation expression needs DATACENTRE var names")
    try:
        return _script_decompile_expression(
            compiled, var_names, functions, window_names)
    except DecompileError as exc:
        raise UnsupportedExpression(str(exc)) from exc


def _parse_shape_animations(content, pos, anim_count):
    animations = []
    for _ in range(anim_count):
        anim_type = struct.unpack_from("<I", content, pos)[0]
        pos += 4
        if anim_type not in ANIM_CLASSES:
            raise ValueError(f"unknown animation type {anim_type:#x}")
        if content[pos] != 0x0A:
            raise ValueError(f"animation expr marker {content[pos]:#x} != 0x0a")
        pos += 1
        expr_len = struct.unpack_from("<I", content, pos)[0]
        pos += 4
        compiled = content[pos:pos + expr_len]
        pos += expr_len
        cls = ANIM_CLASSES[anim_type]
        if cls in ("CAniBrush", "CAniPen"):
            n1 = struct.unpack_from("<I", content, pos)[0]
            n2 = struct.unpack_from("<I", content, pos + 4 + 4 * n1)[0]
            rest_len = 8 + 4 * n1 + 4 * n2
            rest = content[pos:pos + rest_len]
            pos += rest_len
            animations.append(dict(cls=cls, compiled=compiled, rest=rest))
        elif cls == "CAniBlink":
            rest = content[pos:pos + 20]
            pos += 20
            animations.append(dict(cls=cls, compiled=compiled, rest=rest))
        elif cls == "CAniVisible":
            rest = content[pos:pos + 4]
            pos += 4
            animations.append(dict(cls=cls, compiled=compiled, rest=rest))
        else:  # CAniClick
            n = struct.unpack_from("<I", content, pos)[0]
            pos += 4
            texts = []
            for _ in range(n):
                ln = struct.unpack_from("<I", content, pos)[0]
                pos += 4
                texts.append(content[pos:pos + ln].decode("utf-8"))
                pos += ln
            n2 = struct.unpack_from("<I", content, pos)[0]
            pos += 4
            array2 = [struct.unpack_from("<I", content, pos + 4 * i)[0]
                      for i in range(n2)]
            pos += 4 * n2
            n3 = struct.unpack_from("<I", content, pos)[0]
            pos += 4
            array3 = [struct.unpack_from("<I", content, pos + 4 * i)[0]
                      for i in range(n3)]
            pos += 4 * n3
            click_tail = content[pos:pos + 8]
            pos += 8
            animations.append(dict(cls=cls, compiled=compiled, texts=texts,
                                   array2=array2, array3=array3,
                                   click_tail=click_tail))
    return animations, pos


def parse_runtime_shape(kind, code, payload):
    """Parse a runtime 0x5002/0x5004/0x5005/0x5006/0x5007/0x501d/0x501e payload."""
    if kind not in SHAPE_KINDS:
        raise ValueError(f"not a shape kind: {kind:#x}")
    version_style = code >> 16
    if version_style & 0xFF != 10:
        raise ValueError(f"unexpected shape version {version_style & 0xFF}")
    if payload[0:3] != b"\x00" * 3 or payload[4:7] != b"\x00" * 3:
        raise ValueError(f"unexpected shape header {payload[:7].hex()}")
    rect_pen_brush = payload[7:55]
    tail = payload[55:59]
    name_len = struct.unpack_from("<I", payload, 59)[0]
    name = payload[63:63 + name_len].decode("utf-8")
    content = payload[63 + name_len:]
    if len(content) < 16 or content[10:12] != b"\x00\x00":
        raise ValueError("bad shape content/metadata")
    anim_count = struct.unpack_from("<I", content, 12)[0]
    animations, pos = _parse_shape_animations(content, 16, anim_count)
    extra_tail = b""
    if kind in SHAPE_FIXED_TAIL:
        need = SHAPE_FIXED_TAIL[kind]
        if need:
            extra_tail = content[pos:pos + need]
            if len(extra_tail) != need:
                raise ValueError(f"{kind:#x} missing {need}-byte shape tail")
            pos += need
    elif kind == 0x5007:
        if pos + 6 > len(content):
            raise ValueError("0x5007 missing polygon header")
        n_pts = struct.unpack_from("<H", content, pos)[0]
        poly_len = 6 + 8 * n_pts
        extra_tail = content[pos:pos + poly_len]
        if len(extra_tail) != poly_len:
            raise ValueError(f"0x5007 polygon truncated: {len(extra_tail)} != {poly_len}")
        pos += poly_len
    elif kind == 0x5017:
        if pos + 4 > len(content):
            raise ValueError("0x5017 missing polyline header")
        n_pts = struct.unpack_from("<H", content, pos + 2)[0]
        poly_len = 4 + 8 * n_pts
        extra_tail = content[pos:pos + poly_len]
        if len(extra_tail) != poly_len:
            raise ValueError(f"0x5017 polyline truncated: {len(extra_tail)} != {poly_len}")
        pos += poly_len
    if pos != len(content):
        raise ValueError(f"shape content parsed to {pos}, len {len(content)}")
    return dict(kind=kind, style=version_style >> 8, word=payload[3],
                rect=struct.unpack_from("<4i", rect_pen_brush, 0),
                rect_pen_brush=rect_pen_brush, tail=tail, name=name,
                metadata=content[:12], animations=animations,
                corner_radii=extra_tail)


def _editor_animation(anim, var_names, functions=None, window_names=None):
    cls = anim["cls"]
    out = b"\xff\xff\x00\x00" + struct.pack("<H", len(cls)) + cls.encode("ascii")
    out += struct.pack("<f", 1.0)
    out += editor_text(
        decompile_expression(anim["compiled"], var_names, functions, window_names))
    if cls in ("CAniBrush", "CAniPen"):
        rest = anim["rest"]
        n1 = struct.unpack_from("<I", rest, 0)[0]
        n2 = struct.unpack_from("<I", rest, 4 + 4 * n1)[0]
        if n1 > 0xFFFF or n2 > 0xFFFF:
            raise ValueError("brush/pen count does not fit editor u16")
        out += struct.pack("<H", n1) + rest[4:4 + 4 * n1]
        out += struct.pack("<H", n2) + rest[8 + 4 * n1:8 + 4 * n1 + 4 * n2]
    elif cls in ("CAniBlink", "CAniVisible"):
        out += anim["rest"]
    else:  # CAniClick
        out += struct.pack("<H", len(anim["texts"]))
        for text in anim["texts"]:
            out += editor_text(text)
        out += struct.pack("<H", len(anim["array2"]))
        out += b"".join(struct.pack("<I", v) for v in anim["array2"])
        out += struct.pack("<H", len(anim["array3"]))
        out += b"".join(struct.pack("<I", v) for v in anim["array3"])
        out += anim["click_tail"]
    return out


def normalize_rect(rect, group_rect):
    gx, gy, gr, gb = group_rect
    return (round((rect[0] - gx) * 10000 / (gr - gx)),
            round((rect[1] - gy) * 10000 / (gb - gy)),
            round((rect[2] - gx) * 10000 / (gr - gx)),
            round((rect[3] - gy) * 10000 / (gb - gy)))


def denormalize_rect(rect, group_rect):
    gx, gy, gr, gb = group_rect
    return (round(gx + rect[0] * (gr - gx) / 10000),
            round(gy + rect[1] * (gb - gy) / 10000),
            round(gx + rect[2] * (gr - gx) / 10000),
            round(gy + rect[3] * (gb - gy) / 10000))


def convert_shape(kind, code, payload, var_names, group_rect=None,
                  functions=None, window_names=None):
    """Runtime shape -> editor shape payload.

    Flat (default): absolute rect, valid as a top-level record.
    With group_rect: rect normalised as an editor group child.
    """
    shape = parse_runtime_shape(kind, code, payload)
    rect = shape["rect"]
    if group_rect is not None:
        rect = normalize_rect(rect, group_rect)
    out = struct.pack("<f2I", 1.0, shape["style"], shape["word"])
    out += struct.pack("<4i", *rect) + shape["rect_pen_brush"][16:]
    out += struct.pack("<H", len(shape["animations"]))
    for anim in shape["animations"]:
        out += _editor_animation(anim, var_names, functions, window_names)
    out += shape["tail"] + editor_text(shape["name"])
    out += struct.pack("<H", 12) + b"\x00\x00" + shape["metadata"][:10]
    out += shape["corner_radii"]
    return out


def convert_symbol_5039(payload, var_names, convert_child_fn,
                        functions=None, window_names=None):
    """Runtime 0x5039 (Symbol / Unit CDrawCell) -> editor 0x5039 payload."""
    ver, style_word = struct.unpack_from("<2I", payload, 0)
    if ver != 10:
        raise ValueError(f"0x5039 unexpected version {ver}")
    rect_pen_brush = payload[9:57]
    tail = payload[57:61]
    name_len = struct.unpack_from("<I", payload, 61)[0]
    name = payload[65:65 + name_len].decode("utf-8")
    pos = 65 + name_len
    meta16 = payload[pos:pos + 16]
    pos += 16
    anim_count = struct.unpack_from("<I", meta16, 12)[0]
    animations, pos = _parse_shape_animations(payload, pos, anim_count)
    child_count = struct.unpack_from("<I", payload, pos)[0]
    pos += 4
    ed_children = []
    for _ in range(child_count):
        ck, cc = struct.unpack_from("<2I", payload, pos)
        reclen = (cc + 15) // 2 if cc & 1 else ((cc & 0xFFFF) + 12) // 2
        cp = payload[pos + 8:pos + reclen]
        pos += reclen
        ed_children.append((ck, convert_child_fn(ck, cc, cp)))
    if pos != len(payload):
        raise ValueError(f"0x5039 trailing bytes {pos}/{len(payload)}")

    out = bytearray()
    out += struct.pack("<f2I", 317.1, 0, 1 if style_word == 0x100 else 0)
    out += rect_pen_brush
    out += struct.pack("<H", len(animations))
    for anim in animations:
        out += _editor_animation(anim, var_names, functions, window_names)
    out += tail + editor_text(name)
    out += struct.pack("<H", 12) + b"\x00\x00" + meta16[:10]
    out += struct.pack("<I", len(ed_children))
    for ck, ed_child in ed_children:
        if len(ed_child) < 0xFFFF:
            out += struct.pack("<IH", ck, len(ed_child))
        else:
            out += struct.pack("<IHI", ck, 0xFFFF, len(ed_child))
        out += ed_child
    return bytes(out)


def parse_editor_shape(payload):
    """Parse an editor shape payload (top-level or group child)."""
    version, style, word = struct.unpack_from("<f2I", payload, 0)
    rect_pen_brush = payload[12:60]
    anim_count = struct.unpack_from("<H", payload, 60)[0]
    pos = 62
    animations = []
    for _ in range(anim_count):
        if payload[pos:pos + 2] != b"\xff\xff":
            raise ValueError("animation class marker missing")
        pos += 4
        name_len = struct.unpack_from("<H", payload, pos)[0]
        pos += 2
        cls = payload[pos:pos + name_len].decode("ascii")
        pos += name_len + 4  # class name + version float
        expr, pos = parse_editor_text(payload, pos)
        if cls in ("CAniBrush", "CAniPen"):
            n1 = struct.unpack_from("<H", payload, pos)[0]
            n2 = struct.unpack_from("<H", payload, pos + 2 + 4 * n1)[0]
            rlen = 4 + 4 * n1 + 4 * n2
            rest, pos = payload[pos:pos + rlen], pos + rlen
            animations.append(dict(cls=cls, expr=expr, rest=rest))
        elif cls == "CAniBlink":
            rest, pos = payload[pos:pos + 20], pos + 20
            animations.append(dict(cls=cls, expr=expr, rest=rest))
        elif cls == "CAniVisible":
            rest, pos = payload[pos:pos + 4], pos + 4
            animations.append(dict(cls=cls, expr=expr, rest=rest))
        elif cls == "CAniClick":
            n = struct.unpack_from("<H", payload, pos)[0]
            pos += 2
            texts = []
            for _ in range(n):
                text, pos = parse_editor_text(payload, pos)
                texts.append(text)
            n2 = struct.unpack_from("<H", payload, pos)[0]
            pos += 2
            array2 = [struct.unpack_from("<I", payload, pos + 4 * i)[0]
                      for i in range(n2)]
            pos += 4 * n2
            n3 = struct.unpack_from("<H", payload, pos)[0]
            pos += 2
            array3 = [struct.unpack_from("<I", payload, pos + 4 * i)[0]
                      for i in range(n3)]
            pos += 4 * n3
            click_tail, pos = payload[pos:pos + 8], pos + 8
            animations.append(dict(cls=cls, expr=expr, texts=texts,
                                   array2=array2, array3=array3,
                                   click_tail=click_tail))
        else:
            raise ValueError(f"unknown editor animation class {cls}")
    tail = payload[pos:pos + 4]
    pos += 4
    name, pos = parse_editor_text(payload, pos)
    meta_len = struct.unpack_from("<H", payload, pos)[0]
    pos += 2
    metadata = payload[pos:pos + meta_len]
    pos += meta_len
    if pos != len(payload):
        raise ValueError(f"editor shape parsed to {pos}, len {len(payload)}")
    return dict(version=version, style=style, word=word,
                rect=struct.unpack_from("<4i", rect_pen_brush, 0),
                rect_pen_brush=rect_pen_brush, tail=tail, name=name,
                metadata=metadata, animations=animations)


def parse_group(payload):
    """Parse an editor 0x503a group payload into header + children."""
    version, style, word = struct.unpack_from("<f2I", payload, 0)
    rect_pen_brush = payload[12:60]
    anim_count = struct.unpack_from("<H", payload, 60)[0]
    if anim_count:
        raise ValueError("group with animations not supported")
    tail = payload[62:66]
    name, pos = parse_editor_text(payload, 66)
    meta_len = struct.unpack_from("<H", payload, pos)[0]
    pos += 2
    metadata = payload[pos:pos + meta_len]
    pos += meta_len
    child_count = struct.unpack_from("<I", payload, pos)[0]
    pos += 4
    children = []
    for _ in range(child_count):
        kind, size = struct.unpack_from("<IH", payload, pos)
        pos += 6
        if size == 0xFFFF:
            size = struct.unpack_from("<I", payload, pos)[0]
            pos += 4
        children.append((kind, payload[pos:pos + size]))
        pos += size
    if pos != len(payload):
        raise ValueError(f"group parsed to {pos}, len {len(payload)}")
    return dict(version=version, style=style, word=word,
                rect=struct.unpack_from("<4i", rect_pen_brush, 0),
                rect_pen_brush=rect_pen_brush, tail=tail, name=name,
                metadata=metadata, children=children)


def build_group(name, children, rect=None, tail=b"\x00\x00\x00\x80",
                metadata=b"\x00" * 12, word=0):
    """Build an editor group from flat (absolute-rect) shape children.

    Only for use when group boundaries are known from elsewhere;
    runtime alone does not encode them.  Children must be editor
    shape payloads with absolute rects (e.g. convert_shape output);
    their rects are normalised against the union rect here.
    """
    parsed = [parse_editor_shape(payload) for _, payload in children]
    if rect is None:
        rect = (min(p["rect"][0] for p in parsed),
                min(p["rect"][1] for p in parsed),
                max(p["rect"][2] for p in parsed),
                max(p["rect"][3] for p in parsed))
    out = struct.pack("<f2I", 317.1, 0, word)
    out += struct.pack("<4i", *rect) + GROUP_PEN_BRUSH
    out += struct.pack("<H", 0) + tail + editor_text(name)
    out += struct.pack("<H", len(metadata)) + metadata
    out += struct.pack("<I", len(children))
    for (kind, payload), shape in zip(children, parsed):
        child = (payload[:12]
                 + struct.pack("<4i", *normalize_rect(shape["rect"], rect))
                 + payload[28:])
        if len(child) < 0xFFFF:
            out += struct.pack("<IH", kind, len(child))
        else:
            out += struct.pack("<IHI", kind, 0xFFFF, len(child))
        out += child
    return out


def flatten_editor_controls(top_controls):
    """[(kind, payload)] top-level -> flat list with depth/group info.

    Each entry: dict(kind, payload, depth, group_rect, group_name).
    Order matches runtime control order on the sample.
    """
    flat = []
    for kind, payload in top_controls:
        if kind == GROUP_KIND:
            group = parse_group(payload)
            for child_kind, child_payload in group["children"]:
                flat.append(dict(kind=child_kind, payload=child_payload,
                                 depth=1, group_rect=group["rect"],
                                 group_name=group["name"]))
        else:
            flat.append(dict(kind=kind, payload=payload, depth=0,
                             group_rect=None, group_name=None))
    return flat
