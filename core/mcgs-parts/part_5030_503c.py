#!/usr/bin/env python3
"""Converters for MCGS control types 0x5030 (Free Report Table) and 0x503c (ComboBox),
plus shared multi-event CEventDispatch parser used by 0x5008 and 0x503c.
"""
import struct

from mcgs_script import decompile_expression, decompile_script
from part_5008 import _font_entry

_COMBO_ICON_0 = bytes.fromhex(
    "10000000090000000900000032010000424d3201000000000000360000002800"
    "000009000000090000000100180000000000fc00000000000000000000000000"
    "00000000000056454354c9000000c3000000270000000100ffff000009004344"
    "72617743656c6ccd8c9e4300000000000000000300000082000000c30000009b"
    "000000010006000000010000000100000000000000010000000000c0c0c00000"
    "000000000000000080fffeff000c0000000df0adba0df0adba00000100000004"
    "5000005a000000803f0000000000000000000000000000000010270000102700"
    "0001000600000001000000010000006b6b6b000100000000006b6b6b00000000"
    "00000000000480fffeff03a763f64e36000c0000000df0adba0df0adba000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000".replace("0df0adba", "00000000")
)
_COMBO_ICON_1 = bytes.fromhex(
    "10000000090000000900000032010000424d3201000000000000360000002800"
    "000009000000090000000100180000000000fc00000000000000000000000000"
    "00000000000056454354cb0000009c000000680000000100ffff000009004344"
    "72617743656c6ccd8c9e43000000000000000014010000e30000008a01000014"
    "010000010006000000010000000100000000000000010000000000c0c0c00000"
    "000000000000000080fffeff000c000000000000000000000000000100000004"
    "5000005c000000803f00000000000000004000000060000000d0260000b02600"
    "00000006000000010000000100000000000000010000000000ffffff00000000"
    "00000000000480fffeff04a763f64e330033000c000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000"
)

SYSTEM_VARIABLES = {
    -1: "$Year", -2: "$Month", -3: "$Day", -4: "$Hour",
    -5: "$Minute", -6: "$Second", -13: "$username",
}


def editor_text(value):
    payload = value.encode("utf-16le")
    units = len(payload) // 2
    if units < 0xFF:
        return b"\xff\xfe\xff" + bytes([units]) + payload
    return b"\xff\xfe\xff\xff" + struct.pack("<H", units) + payload


class _Cursor:
    def __init__(self, buf, pos=0):
        self.buf = buf
        self.pos = pos

    def take(self, n):
        chunk = self.buf[self.pos:self.pos + n]
        if len(chunk) != n:
            raise ValueError(f"EOF at {self.pos}, need {n}")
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


def _var_name(var_id, variables):
    if var_id in SYSTEM_VARIABLES:
        return SYSTEM_VARIABLES[var_id]
    if variables is None or var_id < 0:
        return ""
    if isinstance(variables, dict):
        return variables.get(var_id, "")
    if var_id < len(variables):
        return variables[var_id]
    return ""


def _font_map_full(fpairs, fonts):
    """Font map for 0x5030/0x503c: preserves (1, 2) default pair when present."""
    if len(fpairs) >= 2:
        (l0, f0), (l1, f1) = fpairs[0], fpairs[1]
        lf0, _ = _font_entry(f0, fonts)
        lf1, _ = _font_entry(f1, fonts)
        same_m = lf0[0:4] == lf1[0:4] and lf0[16:20] == lf1[16:20]
        if same_m and f0 != f1 and (f0, f1) != (1, 2):
            entries = [(l0, f0)]
        else:
            entries = list(fpairs[:2])
    else:
        entries = list(fpairs)
    if len(fpairs) > 2:
        entries = list(entries) + list(fpairs[2:])
    out = struct.pack("<I", len(entries))
    for lang, fid in entries:
        lf, face = _font_entry(fid, fonts)
        out += struct.pack("<I", lang) + lf + editor_text(face)
    return out


def parse_rt_event_array(c, ev_cnt, first_ev_flag, variables=None,
                         functions=None, window_names=None):
    """Parse ev_cnt runtime CEventDispatch blocks -> raw editor CObArray bytes.

    Used for window-level events (KeyDown/KeyUp) in WndUser trailer where there
    is no outer control-metadata length prefix or meta8 trailer.
    """
    body = bytearray(struct.pack("<H", ev_cnt))
    for i in range(ev_cnt):
        ev_flag = first_ev_flag if i == 0 else c.u32()
        ev_name = c.text()
        ev_id = c.u32()
        _z0 = c.u32()
        neg1 = c.u32()
        clen = c.u32()
        raw_comp = c.take(clen)
        if len(raw_comp) < 4 or raw_comp[:4] != b"\x00\x00\x00\x00":
            raise ValueError(f"bad CEventDispatch compiled header at {c.pos - clen}")
        n1 = c.u32()
        names_arr = [c.text() for _ in range(n1)]
        n2 = c.u32()
        types_arr = [c.u32() for _ in range(n2)]
        n3 = c.u32()
        flags_arr = [c.u32() for _ in range(n3)]
        try:
            script = decompile_script(raw_comp, variables, functions, window_names)
        except Exception:
            script = ""
        if i == 0:
            body += b"\xff\xff\x00\x00" + struct.pack("<H", 14) + b"CEventDispatch"
        else:
            body += b"\x01\x80"
        body += struct.pack("<I", clen) + b"\x00\x00" + raw_comp[4:]
        body += struct.pack("<H", n1) + b"".join(editor_text(s) for s in names_arr)
        body += struct.pack("<H", n2) + b"".join(struct.pack("<I", v) for v in types_arr)
        body += struct.pack("<H", n3) + b"".join(struct.pack("<I", v) for v in flags_arr)
        body += struct.pack("<I", ev_flag) + editor_text(ev_name)
        body += struct.pack("<I", ev_id) + editor_text("") + struct.pack("<I", neg1)
        body += editor_text(script) + b"\x00\x00"
    return bytes(body)


def parse_rt_event_dispatches(c, ev_cnt, first_ev_flag, variables=None,
                               functions=None, window_names=None,
                               meta8=None):
    """Parse ev_cnt runtime CEventDispatch blocks -> editor event_metadata bytes."""
    body = bytearray(struct.pack("<H", ev_cnt))
    for i in range(ev_cnt):
        ev_flag = first_ev_flag if i == 0 else c.u32()
        ev_name = c.text()
        ev_id = c.u32()
        _z0 = c.u32()
        neg1 = c.u32()
        clen = c.u32()
        raw_comp = c.take(clen)
        if len(raw_comp) < 4 or raw_comp[:4] != b"\x00\x00\x00\x00":
            raise ValueError(f"bad CEventDispatch compiled header at {c.pos - clen}")
        n1 = c.u32()
        names_arr = [c.text() for _ in range(n1)]
        n2 = c.u32()
        types_arr = [c.u32() for _ in range(n2)]
        n3 = c.u32()
        flags_arr = [c.u32() for _ in range(n3)]
        try:
            script = decompile_script(raw_comp, variables, functions, window_names)
        except Exception:
            script = ""
        if i == 0:
            body += b"\xff\xff\x00\x00" + struct.pack("<H", 14) + b"CEventDispatch"
        else:
            body += b"\x01\x80"
        body += struct.pack("<I", clen) + b"\x00\x00" + raw_comp[4:]
        body += struct.pack("<H", n1) + b"".join(editor_text(s) for s in names_arr)
        body += struct.pack("<H", n2) + b"".join(struct.pack("<I", v) for v in types_arr)
        body += struct.pack("<H", n3) + b"".join(struct.pack("<I", v) for v in flags_arr)
        body += struct.pack("<I", ev_flag) + editor_text(ev_name)
        body += struct.pack("<I", ev_id) + editor_text("") + struct.pack("<I", neg1)
        body += editor_text(script)
        if i < ev_cnt - 1:
            body += b"\x00\x00"
    if meta8 is not None and len(meta8) == 8:
        body += b"\x00\x00" + meta8 + b"\x00\x00"
    else:
        body += b"\x00" * 12
    if len(body) < 0xFFFF:
        return struct.pack("<H", len(body)) + bytes(body)
    return b"\xff\xff" + struct.pack("<I", len(body)) + bytes(body)


def rebuild_503c(payload, ctx=None):
    """Runtime 0x503c (ComboBox) payload -> editor 0x503c payload."""
    fonts = _ctx_get(ctx, "fonts")
    variables = _ctx_get(ctx, "variables")
    functions = _ctx_get(ctx, "functions")
    window_names = _ctx_get(ctx, "window_names")
    c = _Cursor(payload)
    ver = c.u32()
    if ver != 10:
        raise ValueError(f"0x503c unexpected version {ver}")
    sty = c.u32()
    c.u8()  # flag
    rpb = c.take(48)
    base = c.take(4)
    name = c.text()
    meta16 = c.take(16)
    ev_cnt = struct.unpack_from("<H", meta16, 8)[0]
    ev_flag0 = struct.unpack_from("<I", meta16, 12)[0]
    event_meta = None
    if ev_cnt > 0:
        event_meta = parse_rt_event_dispatches(
            c, ev_cnt, ev_flag0, variables, functions, window_names)
        anim_cnt = c.u32()
    else:
        anim_cnt = ev_flag0
    if anim_cnt != 0:
        raise ValueError(f"0x503c unexpected anim_cnt={anim_cnt}")

    icnt = c.u32()
    items = [c.text() for _ in range(icnt)]
    s_empty = c.text()
    s_var1 = c.text()
    var1_id = c.i32()
    var1_type = c.u32()
    s_var2 = c.text()
    var2_id = c.i32()
    var2_type = c.u32()
    colors12 = c.take(12)
    if c.u8() != 0:
        raise ValueError("0x503c font separator != 0")
    fcnt = c.u32()
    fpairs = [(c.u32(), c.u32()) for _ in range(fcnt)]
    mid11 = c.take(11)

    for k in range(2):
        vlen = c.u32()
        blk = c.take(vlen)
        if blk[:2] != b"VE":
            raise ValueError(f"0x503c expected VE block {k}")

    mode_flag = c.u32()
    list_var_id = c.i32()
    list_var_type = c.u32()
    tail_rest = c.take(35)
    if c.pos != len(payload):
        raise ValueError(f"0x503c trailing bytes {c.pos}/{len(payload)}")
    max_rows = struct.unpack_from("<I", tail_rest, 27)[0]
    list_var_name = _var_name(list_var_id, variables)
    if var1_id == -1 and var1_type == 0:
        var1_type = 3

    out = bytearray()
    out += struct.pack("<f2I", 325.2, 0x100, 1 if sty == 0x100 else 0)
    out += b"\x00" * 8 + editor_text("")
    out += rpb
    out += struct.pack("<H", 0) + base + editor_text(name)
    if event_meta is not None:
        out += event_meta
    else:
        out += struct.pack("<H", 12) + b"\x00\x00" + meta16[:10]
    out += struct.pack("<H", icnt) + b"".join(editor_text(it) for it in items)
    out += editor_text(s_empty)
    out += editor_text(s_var1) + struct.pack("<iI", var1_id, var1_type)
    out += editor_text(s_var2) + struct.pack("<iI", var2_id, var2_type)
    out += colors12 + b"\x00" + _font_map_full(fpairs, fonts) + mid11
    out += _COMBO_ICON_0
    out += _COMBO_ICON_1
    out += struct.pack("<I", mode_flag) + editor_text(list_var_name)
    out += struct.pack("<iI", list_var_id, list_var_type)
    out += editor_text("") + editor_text("") + b"\x00" * 6 + struct.pack("<I", max_rows)
    return bytes(out)


def rebuild_5030(payload, ctx=None):
    """Runtime 0x5030 (Free Report Table) payload -> editor 0x5030 payload."""
    fonts = _ctx_get(ctx, "fonts")
    variables = _ctx_get(ctx, "variables")
    functions = _ctx_get(ctx, "functions")
    window_names = _ctx_get(ctx, "window_names")
    c = _Cursor(payload)
    ver = c.u32()
    if (ver & 0xFF) != 11 or (ver & 0x00FEFF00) != 0:
        raise ValueError(f"0x5030 unexpected version {ver}")
    sty = c.u32()
    c.u8()  # flag
    if (ver >> 16) & 0xFF == 1:
        c.take(12)  # link/template header extension
    rpb = c.take(48)
    base = c.take(4)
    name = c.text()
    meta16 = c.take(16)
    n_rows = c.u32()
    row_defs = c.take(n_rows * 20)
    inner_rpb = c.take(48)
    if c.u8() != 0:
        raise ValueError("0x5030 table font separator != 0")
    tf_cnt = c.u32()
    tf_pairs = [(c.u32(), c.u32()) for _ in range(tf_cnt)]
    n_cols = c.u32()
    cols = []
    for ci in range(n_cols):
        col_def = c.take(20)
        rc = c.u32()
        if rc != n_rows:
            raise ValueError(f"0x5030 col {ci} rows {rc} != {n_rows}")
        cells = []
        for _ in range(rc):
            cell_type = c.u32()
            s1 = c.text()
            s2 = c.text()
            align = c.u32()
            u_zero = c.u32()
            fmt = c.text()
            colors40 = c.take(40)
            if c.u8() != 0:
                raise ValueError("0x5030 cell font separator != 0")
            cf_cnt = c.u32()
            cf_pairs = [(c.u32(), c.u32()) for _ in range(cf_cnt)]
            w1, w2, w3 = c.u32(), c.u32(), c.u32()
            extra8 = c.take(8)
            txt = c.text()
            clen = c.u32()
            comp = c.take(clen)
            if not txt and clen > 0:
                try:
                    txt = decompile_expression(comp, variables, functions, window_names)
                except Exception:
                    pass
            tail88 = c.take(88)
            if tail88[87] == 1:
                c.take(12)  # runtime cell extension when tail88[87] == 1
            cells.append((
                cell_type, s1, s2, align, u_zero, fmt, colors40,
                cf_pairs, w1, w2, w3, extra8, txt, tail88,
            ))
        cols.append((col_def, cells))
    if c.pos + 4 != len(payload) or payload[c.pos:] != b"\x00\x00\x00\x00":
        raise ValueError(f"0x5030 trailing bytes {c.pos}/{len(payload)}")

    out = bytearray()
    out += struct.pack("<f2I", 323.12, 0x100, 1 if sty == 0x100 else 0)
    out += b"\x00" * 8 + editor_text("")
    out += rpb
    out += struct.pack("<H", 0) + base + editor_text(name)
    out += struct.pack("<H", 12) + b"\x00\x00" + meta16[:10]
    out += struct.pack("<2I", 1, n_cols)
    for ci, (col_def, cells) in enumerate(cols):
        out += struct.pack("<I", n_rows)
        for (cell_type, s1, s2, align, u_zero, fmt, colors40,
             cf_pairs, w1, w2, w3, extra8, txt, tail88) in cells:
            out += struct.pack("<I", cell_type) + editor_text(s1) + editor_text(s2)
            out += struct.pack("<2I", align, u_zero) + editor_text(fmt)
            out += colors40 + b"\x00" + _font_map_full(cf_pairs, fonts)
            out += struct.pack("<3I", w1, w2, w3) + extra8 + editor_text(txt)
            out += tail88[0:4] + b"\x00" * 20 + editor_text("") + b"\x00" * 8 + editor_text("")
            out += tail88[56:60] + editor_text("") + b"\x00" * 4 + tail88[68:72]
            out += editor_text("") + editor_text("") + b"\x00" * 4 + editor_text("")
            out += tail88[40:44] + b"\x00" * 8 + editor_text("") + b"\x00" * 4
            out += editor_text("") + editor_text("") + b"\x00" * 20
        col_flag = 4 if ci == n_cols - 1 else (n_rows + 3 if n_rows < 10 else n_rows + 1)
        out += struct.pack("<I", col_flag) + col_def
    out += struct.pack("<4IH", 5, 1, 5, 1, 0) + rpb[:16]
    out += struct.pack("<I", n_rows) + row_defs + inner_rpb + b"\x00" + _font_map_full(tf_pairs, fonts)
    return bytes(out)
