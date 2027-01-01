"""McgsPro runtime -> editor converters for 6 rare dashboard/flow controls:
  - 0x5026: CDrawFlow (流动块)
  - 0x5029: CDrawSlider (滑动输入器)
  - 0x502d: CDrawPic (实时曲线)
  - 0x502e: CDrawHisPic (历史曲线)
  - 0x5031: CDrawSliderFill (百分比填充 / 棒图)
  - 0x5032: CDrawRotateTbl (旋转仪表)

All field layouts and bit-packing rules are reverse-engineered 1:1 from
McgsSetPro.exe CompileToRun (slot[37]) and Serialize (SerB) and verified
against real instances from McgsPro 3.5.2 samples and customer backups.
"""

import struct

from mcgs_script import decompile_expression, decompile_script
from part_5030_503c import (
    _Cursor,
    _ctx_get,
    _font_map_full,
    editor_text,
    parse_rt_event_dispatches,
)


def _write_count(n):
    if n < 0xFFFF:
        return struct.pack("<H", n)
    return b"\xff\xff" + struct.pack("<I", n)


def _mfc_byte_array(raw):
    return _write_count(len(raw)) + raw


def _mfc_string_array(items):
    return _write_count(len(items)) + b"".join(editor_text(s) for s in items)


def _rt_font(c):
    sep = c.u8()
    if sep != 0:
        raise ValueError(f"expected font separator 0, got {sep}")
    fcnt = c.u32()
    return [(c.u32(), c.u32()) for _ in range(fcnt)]


def _ed_font(fpairs, fonts):
    return b"\x00" + _font_map_full(fpairs, fonts)


def _rt_bytes(c):
    n = c.u32()
    return c.take(n)


def _parse_rt_common(payload, kind_hex, ctx):
    variables = _ctx_get(ctx, "variables")
    functions = _ctx_get(ctx, "functions")
    window_names = _ctx_get(ctx, "window_names")
    c = _Cursor(payload)
    ver = c.u32()
    if ver != 10:
        raise ValueError(f"{kind_hex} unexpected runtime version {ver}")
    sty = c.u32()
    c.u8()  # flag
    rpb = c.take(48)
    base = c.take(4)  # anim_cnt(u16) + base_flags(2B)
    name = c.text()
    meta16 = c.take(16)
    ev_cnt = struct.unpack_from("<H", meta16, 8)[0]
    ev_flag0 = struct.unpack_from("<I", meta16, 12)[0]
    event_meta = None
    if ev_cnt > 0:
        event_meta = parse_rt_event_dispatches(
            c, ev_cnt, ev_flag0, variables, functions, window_names
        )
        anim_cnt = c.u32()
    else:
        anim_cnt = ev_flag0
    if anim_cnt != 0:
        raise ValueError(f"{kind_hex} unexpected anim_cnt={anim_cnt}")
    return c, sty, rpb, base, name, meta16, event_meta


def _ed_prefix(ver_float, sty, rpb, base, name, meta16, event_meta):
    out = bytearray()
    out += struct.pack("<f2I", ver_float, sty, 1 if sty == 0x100 else 0)
    if sty & 0x100:
        out += b"\x00" * 8 + editor_text("")
    out += rpb
    out += struct.pack("<H", 0) + base + editor_text(name)
    if event_meta is not None:
        out += event_meta
    else:
        out += struct.pack("<H", 12) + b"\x00\x00" + meta16[:10]
    return out


def _decomp_expr(raw, ctx):
    if not raw:
        return ""
    try:
        return decompile_expression(
            raw,
            var_names=_ctx_get(ctx, "variables") or None,
            functions=_ctx_get(ctx, "functions"),
            window_names=_ctx_get(ctx, "window_names"),
        )
    except Exception:
        return ""


def rebuild_5029(payload, ctx=None):
    """Runtime 0x5029 (CDrawSlider) -> editor 0x5029."""
    fonts = _ctx_get(ctx, "fonts")
    c, sty, rpb, base, name, meta16, event_meta = _parse_rt_common(
        payload, "0x5029", ctx
    )
    fF4 = c.u32()
    var_id = c.u32()
    var_type = c.u32()
    u18 = c.take(18 * 4)
    fpairs = _rt_font(c)
    s184 = c.text()
    f188_f18c = c.take(8)
    s190 = c.text()
    f194 = c.u32()
    bF8 = _rt_bytes(c)
    _ext = _rt_bytes(c)
    if c.pos != len(payload):
        raise ValueError(f"0x5029 trailing bytes {c.pos}/{len(payload)}")

    out = _ed_prefix(331.1, sty, rpb, base, name, meta16, event_meta)
    out += _mfc_byte_array(bF8)
    out += struct.pack("<3I", fF4, var_id, var_type)
    out += u18
    out += _ed_font(fpairs, fonts)
    out += editor_text(s184)
    out += f188_f18c
    out += editor_text(s190)
    out += struct.pack("<I", f194)
    out += b"\x00" * 16  # CRect(0,0,0,0) recalculated by editor
    out += struct.pack("<9d", *([0.0] * 9))
    return bytes(out)


def rebuild_5031(payload, ctx=None):
    """Runtime 0x5031 (CDrawSliderFill) -> editor 0x5031."""
    fonts = _ctx_get(ctx, "fonts")
    c, sty, rpb, base, name, meta16, event_meta = _parse_rt_common(
        payload, "0x5031", ctx
    )
    fF4 = c.u32()
    u16s = c.take(16 * 4)
    fpairs = _rt_font(c)
    s1AC = c.text()
    s1B0 = c.text()
    s1A0 = c.text()
    f1A4_f1A8 = c.take(8)
    s1B4 = c.text()
    f1B8 = c.u32()
    bF8 = _rt_bytes(c)
    b10C = _rt_bytes(c)
    b120 = _rt_bytes(c)
    b134 = _rt_bytes(c)
    ext = _rt_bytes(c)
    if c.pos != len(payload):
        raise ValueError(f"0x5031 trailing bytes {c.pos}/{len(payload)}")

    mem = (
        editor_text(s1AC)
        + editor_text(s1B0)
        + _mfc_byte_array(b120)
        + _mfc_byte_array(b134)
        + _mfc_byte_array(ext)
    )
    s1A0_packed = f"{s1A0}\x01{mem.hex()}" if mem else s1A0

    out = _ed_prefix(331.1, sty, rpb, base, name, meta16, event_meta)
    out += _mfc_byte_array(bF8)
    out += _mfc_byte_array(b10C)
    out += struct.pack("<I", fF4)
    out += u16s
    out += _ed_font(fpairs, fonts)
    out += editor_text(s1A0_packed)
    out += f1A4_f1A8
    out += editor_text(s1B4)
    out += struct.pack("<I", f1B8)
    out += struct.pack("<6d", *([0.0] * 6))
    return bytes(out)


def rebuild_5032(payload, ctx=None):
    """Runtime 0x5032 (CDrawRotateTbl) -> editor 0x5032."""
    fonts = _ctx_get(ctx, "fonts")
    c, sty, rpb, base, name, meta16, event_meta = _parse_rt_common(
        payload, "0x5032", ctx
    )
    u11 = list(struct.unpack_from("<11I", c.take(44)))
    script_text = ""
    if u11[10] != 0:
        # Runtime compiled script (Run_WriteScript)
        slen = c.u32()
        sraw = c.take(slen)
        try:
            script_text = decompile_script(
                sraw,
                var_names=_ctx_get(ctx, "variables") or None,
                functions=_ctx_get(ctx, "functions"),
                window_names=_ctx_get(ctx, "window_names"),
            )
        except Exception:
            script_text = ""
    u8s = c.take(8 * 4)
    fpairs = _rt_font(c)
    u9s = c.take(9 * 4)
    b214 = _rt_bytes(c)
    b22C = _rt_bytes(c)
    b244 = _rt_bytes(c)
    u6a = c.take(6 * 4)
    b274 = _rt_bytes(c)
    b28C = _rt_bytes(c)
    u6b = c.take(6 * 4)
    b2BC = _rt_bytes(c)
    f2D0 = c.u32()
    _ext = _rt_bytes(c)
    if c.pos != len(payload):
        raise ValueError(f"0x5032 trailing bytes {c.pos}/{len(payload)}")

    out = _ed_prefix(1.0, sty, rpb, base, name, meta16, event_meta)
    # If script decompilation failed or wasn't needed, keep f10C=0 so editor doesn't crash on empty script
    if u11[10] != 0 and not script_text:
        u11[10] = 0
    out += struct.pack("<11I", *u11)
    if u11[10] != 0:
        out += editor_text(script_text) + struct.pack("<I", 0)
    out += u8s
    out += _ed_font(fpairs, fonts)
    out += u9s
    out += editor_text(_decomp_expr(b214, ctx)) + _mfc_byte_array(b214)
    out += editor_text(_decomp_expr(b22C, ctx)) + _mfc_byte_array(b22C)
    out += editor_text(_decomp_expr(b244, ctx)) + _mfc_byte_array(b244)
    out += u6a
    out += editor_text(_decomp_expr(b274, ctx)) + _mfc_byte_array(b274)
    out += editor_text(_decomp_expr(b28C, ctx)) + _mfc_byte_array(b28C)
    out += u6b
    out += editor_text(_decomp_expr(b2BC, ctx)) + _mfc_byte_array(b2BC)
    out += struct.pack("<I", f2D0)
    out += struct.pack("<7d", *([0.0] * 7))
    return bytes(out)


def rebuild_502d(payload, ctx=None):
    """Runtime 0x502d (CDrawPic) -> editor 0x502d."""
    fonts = _ctx_get(ctx, "fonts")
    c, sty, rpb, base, name, meta16, event_meta = _parse_rt_common(
        payload, "0x502d", ctx
    )
    fE4, f1C4, f188, _f184_a, fE8, f1C8 = struct.unpack_from("<6I", c.take(24))
    s31C = c.text()
    sF0 = c.text()
    sEC = c.text()
    s11C = c.text()
    blocks4 = c.take(4 * 20)
    f184_b, f18C, f190, f194, f198 = struct.unpack_from("<5I", c.take(20))
    fpairs1 = _rt_font(c)
    f1B4_1B8 = c.take(8)
    f1BC_1C0 = c.take(8)
    _f1C4_b, _f1C8_b, f1CC, f1E8 = struct.unpack_from("<4I", c.take(16))
    fpairs2 = _rt_font(c)
    f1EC_1F0 = c.take(8)
    s1FC = c.text()
    b200 = _rt_bytes(c)
    curves = []
    for _ in range(6):
        c304 = c.u32()
        c214 = c.text()
        c22C = _rt_bytes(c)
        c2A4 = c.take(16)
        curves.append((c304, c214, c22C, c2A4))
    f334_338 = c.take(8)
    b320 = _rt_bytes(c)
    b108 = _rt_bytes(c)
    bF4 = _rt_bytes(c)
    b120 = _rt_bytes(c)
    _ext = _rt_bytes(c)
    if c.pos != len(payload):
        raise ValueError(f"0x502d trailing bytes {c.pos}/{len(payload)}")

    f1C4_ed = (f1C4 & 0xFFFF) | (0x10000 if fE4 != 0 else 0)
    f184_ed = (f184_b | 2) if f188 != 0 else (f184_b & ~2)
    f1C8_ed = (f1C8 & 0xFFFF) | ((fE8 & 0xFFFF) << 16)
    mem = (
        editor_text(sF0)
        + editor_text(sEC)
        + _mfc_byte_array(b108)
        + _mfc_byte_array(bF4)
        + editor_text(s11C)
        + _mfc_byte_array(b120)
    )
    s31C_packed = f"{s31C}\x01{mem.hex()}"

    out = _ed_prefix(1.0, sty, rpb, base, name, meta16, event_meta)
    out += blocks4
    out += struct.pack("<2I2f3I", f184_ed, f18C, 0.0, 100.0, f190, f194, f198)
    out += _ed_font(fpairs1, fonts)
    out += f1B4_1B8 + f1BC_1C0
    out += struct.pack("<4I", f1C4_ed, f1C8_ed, f1CC, f1E8)
    out += _ed_font(fpairs2, fonts)
    out += f1EC_1F0
    out += editor_text(s1FC)
    out += struct.pack("<I", len(b200)) + b200
    for c304, c214, c22C, c2A4 in curves:
        out += struct.pack("<I", c304) + editor_text(c214)
        out += struct.pack("<I", len(c22C)) + c22C + c2A4
    out += editor_text(s31C_packed)
    out += f334_338
    out += struct.pack("<I", len(b320)) + b320
    return bytes(out)


def rebuild_502e(payload, ctx=None):
    """Runtime 0x502e (CDrawHisPic) -> editor 0x502e."""
    fonts = _ctx_get(ctx, "fonts")
    c, sty, rpb, base, name, meta16, event_meta = _parse_rt_common(
        payload, "0x502e", ctx
    )
    b4_16 = c.take(4 * 16)
    s4C = c.text()
    f4a = c.take(16)
    f148, f14C, f190 = struct.unpack_from("<3I", c.take(12))
    _f150 = c.take(4)
    s154 = c.text()
    f158 = c.u32()
    s8 = [c.text() for _ in range(8)]
    fpairs1 = _rt_font(c)
    f1AC = c.u32()
    s1B0 = c.text()
    mid_blk = c.take(36)  # f1B4(4), f1B8(4), f1BC(4), f1C0(4), f1C4(4), f1C8(4), f1CC(4), f1D0(4), f4b(16)? Wait: 4*9=36 -> let's count:
    # f1B4(4) + f1B8(4) + f1BC(4) + f1C0(4) + f1C4(4) + f1C8(4) + f1CC(4) + f1D0(4) + f1D4..f1E0(16) = 48 bytes!
    mid_blk += c.take(12)
    fpairs2 = _rt_font(c)
    f1FC = c.u32()
    arr1_cnt = c.u32()
    arr1 = []
    for _ in range(arr1_cnt):
        arr1.append((
            c.text(), c.text(), c.u32(), c.u32(), c.u32(),
            c.text(), c.text(), c.u32(),
            c.text(), c.text(), c.text(),
            c.u32(), c.u32(), c.take(16),
        ))
    arr2_cnt = c.u32()
    arr2 = [(c.text(), c.text(), c.u32(), c.u32()) for _ in range(arr2_cnt)]
    tail_blk = c.take(12 * 4)  # f214, f218, f230..f23C(4), f240, f244, f248, f24C, f250 = 11*4 = 44B!
    f254, f258 = struct.unpack_from("<2I", tail_blk[44:48] + c.take(4))
    tail_blk = tail_blk[:44]
    str_arr_cnt = c.u32()
    str_arr = [c.text() for _ in range(str_arr_cnt)]
    _ext = _rt_bytes(c)
    if c.pos != len(payload):
        raise ValueError(f"0x502e trailing bytes {c.pos}/{len(payload)}")

    f14C_ed = f14C | (2 if f190 != 0 else 0)
    f254_ed = f254 | (0x10 if f258 != 0 else 0)

    out = _ed_prefix(335.6076965332031, sty, rpb, base, name, meta16, event_meta)
    out += _mfc_string_array(str_arr)
    out += b4_16
    out += editor_text(s4C)
    out += f4a
    out += struct.pack("<2I", f148, f14C_ed) + b"\x00\x00\x00\x00"
    out += editor_text(s154)
    out += struct.pack("<I", f158)
    out += b"".join(editor_text(s) for s in s8)
    out += _ed_font(fpairs1, fonts)
    out += struct.pack("<I", f1AC)
    out += editor_text(s1B0)
    out += mid_blk
    out += _ed_font(fpairs2, fonts)
    out += struct.pack("<2I", f1FC, arr1_cnt)
    for (a1, a2, u1, u2, u3, b1, b2, u4, c1, c2, c3, u5, u6, raw16) in arr1:
        out += editor_text(a1) + editor_text(a2) + struct.pack("<3I", u1, u2, u3)
        out += editor_text(b1) + editor_text(b2) + struct.pack("<I", u4)
        out += editor_text(c1) + editor_text(c2) + editor_text(c3)
        out += struct.pack("<2I", u5, u6) + raw16
    out += struct.pack("<I", arr2_cnt)
    for a1, a2, u1, u2 in arr2:
        out += editor_text(a1) + editor_text(a2) + struct.pack("<2I", u1, u2)
    out += tail_blk
    out += struct.pack("<I", f254_ed)
    out += b"\x00" * 6  # 3 empty CStringArrays
    return bytes(out)


def rebuild_5026(payload, ctx=None):
    """Runtime 0x5026 (CDrawFlow / 流动块) -> editor 0x5026."""
    c, sty, rpb, base, name, meta16, event_meta = _parse_rt_common(
        payload, "0x5026", ctx
    )
    f6 = c.take(6 * 4)  # +0xF0, +0xF4, +0xFC, +0x100, +0x104, +0x108
    s10C = c.text()
    flags = c.u32()
    s128 = c.text()
    f140 = c.u32()
    n_pts = c.u32()
    cap_pts = c.u32()
    pts_raw = c.take(n_pts * 8)
    b110 = _rt_bytes(c)
    b12C = _rt_bytes(c)
    _ext = _rt_bytes(c)
    if c.pos != len(payload):
        raise ValueError(f"0x5026 trailing bytes {c.pos}/{len(payload)}")

    out = _ed_prefix(1.0, sty, rpb, base, name, meta16, event_meta)
    out += _mfc_byte_array(b110)
    out += _mfc_byte_array(b12C)
    out += f6
    out += editor_text(s10C)
    out += struct.pack("<I", flags)
    out += editor_text(s128)
    out += struct.pack("<3I", f140, n_pts, cap_pts)
    out += pts_raw
    return bytes(out)
