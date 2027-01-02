#!/usr/bin/env python3
"""Reverse-convert McgsPro 3.3.6 / 3.5.x runtime MCGS_DEV / MCGS_CTRLDOC objects
into editor WndDevice / WndControl lbObjects blobs.

Supports multi-device projects combining CDevHalTcpip parents (with child
CDevDll drivers: H5U, H3U, AM600, Siemens_1200, etc.) and standalone CDevDll
devices (OPC UA server, CODESYS free-tag, etc.).

Verified byte-for-byte on supplied samples (see --check):
  MCGS_DEV     258911 -> WndDevice  449588 bytes (H5U + OPC UA)
  MCGS_DEV     978647 -> WndDevice 1726725 bytes (H5U)
  MCGS_CTRLDOC   2885 -> WndControl   1032 bytes

Device conversion needs the editor ObjData blob for variable names
(channel records store variable IDs only):
  python mcgs-device-convert.py device 05-MCGS_DEV.bin ObjData.bin WndDevice.bin
  python mcgs-device-convert.py ctrl   47-MCGS_CTRLDOC.bin WndControl.bin
Add --check <editor-blob> to compare SHA-256 with a known editor blob.

The WndControl menu prefix is the default 3.3.6 menu template (from the
MIT-licensed mcgs-studio skeleton) patched with the runtime menu-item
tail, startup window and properties parsed from MCGS_CTRLDOC.  A
customised menu that does not match the default pattern is rejected
instead of being silently approximated.
"""
import base64
import hashlib
import json
import struct
import sys
from pathlib import Path


class Cursor:
    def __init__(self, buf, pos=0):
        self.buf = buf
        self.pos = pos

    def take(self, n):
        end = self.pos + n
        if end > len(self.buf):
            raise ValueError(f"unexpected EOF at {self.pos}, need {n}")
        chunk = self.buf[self.pos:end]
        self.pos = end
        return chunk

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def i32(self):
        return struct.unpack("<i", self.take(4))[0]

    def text(self):
        """Runtime text: u32 byte length + UTF-8."""
        return self.take(self.u32()).decode("utf-8")


def etext(value):
    """Editor MFC Unicode CString: ff fe ff <len> + UTF-16LE."""
    payload = value.encode("utf-16le")
    units = len(payload) // 2
    if units < 0xFF:
        return b"\xff\xfe\xff" + bytes([units]) + payload
    return b"\xff\xfe\xff\xff" + struct.pack("<H", units) + payload


def read_etext(cursor):
    if cursor.take(3) != b"\xff\xfe\xff":
        raise ValueError(f"expected MFC text at {cursor.pos - 3}")
    n = cursor.u8()
    if n == 0xFF:
        n = cursor.u16()
        if n == 0xFFFF:
            n = cursor.u32()
    return cursor.take(n * 2).decode("utf-16le")


# ---------------------------------------------------------------- ObjData

def _objdata_names(blob, group_strings, alarm_size, alarm_tail):
    if len(blob) < 12 or struct.unpack_from("<I", blob, 4)[0] != len(blob) - 8:
        raise ValueError("ObjData length field mismatch")
    count = struct.unpack_from("<I", blob, 8)[0]
    cursor = Cursor(blob, 12)
    names = {}
    for index in range(count):
        name = read_etext(cursor)
        read_etext(cursor)  # note
        read_etext(cursor)  # unit
        record_start = cursor.pos
        kind = cursor.u32()
        if kind not in (1, 2, 3, 0xFFFFFFFF):
            raise ValueError(f"unsupported variable kind {kind}")
        mid = Cursor(blob, record_start + 36)
        read_etext(mid)
        initial = Cursor(blob, mid.pos + 28)
        read_etext(initial)
        native_id = struct.unpack_from("<I", blob, initial.pos + 12)[0]
        prefix = blob[record_start:initial.pos + 24]
        cursor.pos = initial.pos + 24
        member_count = cursor.u32()
        if kind == 0xFFFFFFFF and group_strings and member_count:
            for _ in range(member_count):
                read_etext(cursor)
        else:
            cursor.take(4 * member_count)
        if cursor.u32():  # alarm on
            for _ in range(cursor.u32()):
                cursor.take(alarm_size)
                read_etext(cursor)
                cursor.take(alarm_tail)
        target_count = cursor.u32()
        for _ in range(target_count):
            read_etext(cursor)
        read_etext(cursor)  # index
        names[native_id] = name
    if cursor.pos != len(blob):
        raise ValueError("ObjData records do not cover the blob")
    return names


def objdata_names(blob):
    errors = []
    for variant in ((False, 40, 0), (False, 52, 4), (True, 40, 0), (True, 52, 4)):
        try:
            return _objdata_names(blob, *variant)
        except (ValueError, UnicodeError, struct.error) as exc:
            errors.append(str(exc))
    raise ValueError("unsupported ObjData layout: " + "; ".join(errors))


# ---------------------------------------------------------------- device

DOC_HEADER = (b"\x01\x00\x00\x00\x00\xcd\xcc\xcc\xcc\xcc\x1c\xc8\x40"
              + etext("MCGS-SET DOCUMENT;VERSION 01.00"))
TYPE_SUFFIX = {64: "", 83: "WUB", 84: "WB", 86: "DUB", 89: "DF", 90: "STR"}
ACCESS = {0: "只读", 1: "只写", 2: "读写"}


def _channel_record(cursor):
    """Runtime channel record (17 bytes) or None if the pattern ends."""
    start = cursor.pos
    raw = cursor.buf[start:start + 17]
    if len(raw) < 17:
        return None
    var_id, kind = struct.unpack_from("<iI", raw)
    if kind not in (1, 2, 3):
        return None
    if raw[8:16] != b"\x01\x00\x00\x00\xff\xff\xff\xff":
        return None
    if raw[16] not in (0xFF, 0x01):
        return None
    cursor.pos += 17
    deal = None
    if raw[16] == 0x01:
        dcnt = cursor.u32()
        if dcnt == 0:
            deal = None
        else:
            for _ in range(dcnt):
                hdr4 = cursor.take(4)
                if hdr4 != b"\x05\x01\x00\x00":
                    raise ValueError(f"bad deal-method header {hdr4.hex()} at {start}")
                deal = cursor.take(32)
    return var_id, kind, deal


class MfcArchive:
    """Tracks MFC CArchive runtime-class and object map IDs (1-based)."""

    def __init__(self):
        self.next_id = 1
        self.class_ids = {}

    def write_class(self, name):
        """Return class tag bytes and register class on first occurrence."""
        cid = self.class_ids.get(name)
        if cid is None:
            cid = self.next_id
            self.class_ids[name] = cid
            self.next_id += 1
            raw = name.encode("ascii")
            return b"\xff\xff\x00\x00" + struct.pack("<H", len(raw)) + raw
        return struct.pack("<H", 0x8000 | cid)

    def write_object(self):
        """Reserve an object map ID for a serialized CObject instance."""
        oid = self.next_id
        self.next_id += 1
        return oid


def _editor_channel(display, variable, var_id, kind, deal, mfc):
    out = etext(display) + etext(variable) + etext("") + etext("")
    out += struct.pack("<iIiIB", var_id, kind, -1, 1, 1 if deal else 0)
    if deal is not None:
        first = "CDevDealMethodGCZH" not in mfc.class_ids
        out += b"\x01\x00" + mfc.write_class("CDevDealMethodGCZH")
        mfc.write_object()
        if first:
            out += deal + b"\x00" * 8
        else:
            out += b"\x00\x00" + deal[2:] + b"\x00" * 8
        out += etext("#通道处理:(5)|")
    return out


def _register_definitions(blob, def_start):
    """Driver register-group definitions (106-byte or 111-byte records)."""
    cursor = Cursor(blob, def_start)
    cursor.u32()  # 0x1f40
    groups = []
    for _ in range(cursor.u32()):
        record_start = cursor.pos
        name_len = cursor.u32()
        cursor.take(name_len)              # e.g. "M寄存器\0"
        cursor.u32()                       # 2
        letter = cursor.take(2).rstrip(b"\x00").decode()
        fmt_len = cursor.u32()
        fmt = cursor.take(fmt_len).rstrip(b"\x00").decode()
        # D/R groups carry a second format (%.2d): record is 111
        # bytes instead of 106.
        second = struct.unpack_from("<I", blob, cursor.pos)[0]
        cursor.pos = record_start + (111 if second == 5 else 106)
        groups.append((letter, fmt.replace("%.", "%0")))
    return groups, cursor.pos


def _try_parse_register_table_blob(raw_blob, ch_count):
    """Family A: H5U/H3U-style register-table binary blob (42B header + 36B records + 0x1f40 defs)."""
    if len(raw_blob) < 42 + ch_count * 36:
        return None
    if struct.unpack_from("<I", raw_blob, 4)[0] != 0x0E:
        return None
    def_start = 42 + ch_count * 36 - 4
    if def_start + 8 > len(raw_blob) or struct.unpack_from("<I", raw_blob, def_start)[0] != 0x1F40:
        return None
    config_word = struct.unpack_from("<I", raw_blob, 8)[0]
    bin_records = [struct.unpack_from("<9I", raw_blob, 42 + i * 36) for i in range(ch_count)]
    groups, end_pos = _register_definitions(raw_blob, def_start)
    if end_pos != len(raw_blob):
        return None
    displays = []
    for fields in bin_records:
        group, address, _enc, type_code, length, _z, access, _one, _z2 = fields
        letter, fmt = groups[group]
        disp = ACCESS[access] + letter + TYPE_SUFFIX[type_code] + (fmt % address)
        if type_code == 90:
            disp += f"_{length}"
        displays.append(disp)
    return config_word, displays


def _try_parse_codesys_freetag_blob(raw_blob, ch_count):
    """Family C: CODESYS free-tag blob (2 sections: config+type tree, then ch_count UTF-8 strings)."""
    if len(raw_blob) < 24:
        return None
    payload = raw_blob[4:]
    tot2, nsec, s0, s1 = struct.unpack_from("<4I", payload, 0)
    if nsec != 2 or tot2 != len(payload) - 20 or s0 + s1 != tot2:
        return None
    sec1_off = 16 + s0
    if sec1_off + 4 > len(payload):
        return None
    cnt = struct.unpack_from("<I", payload, sec1_off)[0]
    if cnt != ch_count:
        return None
    p = sec1_off + 4
    displays = []
    for _ in range(cnt):
        if p + 4 > len(payload):
            return None
        n = struct.unpack_from("<I", payload, p)[0]
        p += 4
        if p + n > len(payload):
            return None
        displays.append(payload[p:p + n].decode("utf-8"))
        p += n
    if p != len(payload):
        return None
    marker = b"\x09\x00\x00\x00MCGS_ROOT"
    mi = payload.find(marker, 0, sec1_off)
    config_word = struct.unpack_from("<I", payload, mi - 4)[0] if mi >= 4 else 0x4E22
    return config_word, displays


def _try_parse_opcua_blob(raw_blob, ch_count):
    """Family D: OPC UA server blob (u32=0x7d0, u32=ch_count, u32=1, then triples + XML)."""
    if len(raw_blob) < 16:
        return None
    payload = raw_blob[4:]
    ver, cnt, one = struct.unpack_from("<3I", payload, 0)
    if ver != 0x07D0 or cnt != ch_count or one != 1:
        return None
    probe = Cursor(payload, 12)
    displays = []
    try:
        for _ in range(ch_count):
            probe.text()
            displays.append(probe.text())
            probe.u32()
    except (ValueError, UnicodeError):
        return None
    return 0xFFFFFFFF, displays


def _try_parse_v20k_channel_table_blob(raw_blob, ch_count):
    """Family B: 0x4e20..0x4e83 (20000+) standard PLC driver blob (AM600, Siemens_1200, etc.)."""
    if len(raw_blob) < 14:
        return None
    payload = raw_blob[4:]
    ver = struct.unpack_from("<H", payload, 0)[0]
    if not (20000 <= ver <= 20099):
        return None
    if ch_count == 0:
        return ver, []
    max_cc_off = min(len(payload) - 4, 512)
    for cc_off in range(6, max_cc_off, 4):
        if struct.unpack_from("<I", payload, cc_off)[0] != ch_count:
            continue
        for prefix_bytes in (28, 32, 24, 20, 36, 40, 16, 44, 48, 12, 52, 56, 60, 64, 8):
            for suffix_bytes in (0, 8, 4, 12, 16, 20, 24, 28, 32):
                p = cc_off + 4
                displays = []
                ok = True
                for _ in range(ch_count):
                    if p + prefix_bytes + 4 > len(payload):
                        ok = False
                        break
                    access = struct.unpack_from("<I", payload, p)[0]
                    if access not in (0, 1, 2):
                        ok = False
                        break
                    slen = struct.unpack_from("<I", payload, p + prefix_bytes)[0]
                    if not (1 <= slen <= 128) or p + prefix_bytes + 4 + slen + suffix_bytes > len(payload):
                        ok = False
                        break
                    sraw = payload[p + prefix_bytes + 4:p + prefix_bytes + 4 + slen]
                    if b"\x00" in sraw:
                        ok = False
                        break
                    s = None
                    for enc in ("gbk", "utf-8"):
                        try:
                            s = sraw.decode(enc)
                            break
                        except UnicodeDecodeError:
                            pass
                    if s is None or not all(ch.isprintable() for ch in s):
                        ok = False
                        break
                    displays.append(s)
                    p += prefix_bytes + 4 + slen + suffix_bytes
                if ok and 0 <= len(payload) - p <= 64:
                    return ver, displays
    return None


MODBUS_AREA = {0: "1", 1: "0", 2: "3", 3: "4"}
MODBUS_TYPE_SUFFIX = {
    20: "",
    64: "",
    80: "BUB",
    81: "BB",
    82: "BD",
    83: "WUB",
    84: "WB",
    85: "WD",
    86: "DUB",
    87: "DB",
    88: "DD",
    89: "DF",
    90: "STR",
}


def _try_parse_omron_nj_blob(raw_blob, ch_count):
    """Family E: Omron NJ tag-based driver blob (ver=20001 / 0x4e21, multi-string records)."""
    if len(raw_blob) < 26:
        return None
    payload = raw_blob[4:]
    ver = struct.unpack_from("<H", payload, 0)[0]
    if ver != 20001:
        return None
    if struct.unpack_from("<I", payload, 18)[0] != ch_count:
        return None
    p = 22
    displays = []
    for _ in range(ch_count):
        if p + 12 > len(payload):
            return None
        access = struct.unpack_from("<I", payload, p)[0]
        if access not in (0, 1, 2):
            return None
        p += 12
        s0 = None
        for si in range(4):
            if p + 4 > len(payload):
                return None
            slen = struct.unpack_from("<I", payload, p)[0]
            p += 4
            if slen > 512 or p + slen > len(payload):
                return None
            sraw = payload[p:p + slen]
            p += slen
            if si == 0:
                for enc in ("gbk", "utf-8"):
                    try:
                        s0 = sraw.decode(enc)
                        break
                    except UnicodeDecodeError:
                        pass
                if s0 is None:
                    return None
        if p + 24 > len(payload):
            return None
        p += 20
        s4len = struct.unpack_from("<I", payload, p)[0]
        p += 4
        if s4len > 512 or p + s4len > len(payload):
            return None
        p += s4len
        displays.append(s0)
    if p != len(payload):
        return None
    return ver, displays


def _try_parse_modbus_32b_blob(raw_blob, ch_count):
    """Family F: Standard ModbusRTU / ModbusTCP-Slave 32-byte-per-channel blob.

    Layout: u32 cfg_len (20 for ModbusRTU, 32 for ModbusTCP Slave), u32 cfg_ver (2000..2003),
    cfg body, then at offset cfg_len+12: u32=2000 (0x07d0), u32=ch_count, ch_count * 32B records.
    """
    if len(raw_blob) < 24:
        return None
    payload = raw_blob[4:]
    cfg_len, cfg_ver = struct.unpack_from("<2I", payload, 0)
    if cfg_ver not in (2000, 2001, 2002, 2003) or cfg_len not in (20, 24, 28, 32, 36, 40):
        return None
    tbl_off = cfg_len + 12
    if tbl_off + 8 + ch_count * 32 != len(payload):
        return None
    magic, cnt = struct.unpack_from("<2I", payload, tbl_off)
    if magic != 2000 or cnt != ch_count:
        return None
    displays = []
    rec_base = tbl_off + 8
    for i in range(ch_count):
        _z, area_idx, addr, type_code, bit_or_len, _rcnt, access, _flag = struct.unpack_from(
            "<8I", payload, rec_base + i * 32
        )
        area = MODBUS_AREA.get(area_idx)
        acc = ACCESS.get(access)
        if area is None or acc is None:
            return None
        if type_code in MODBUS_TYPE_SUFFIX:
            tsuf = MODBUS_TYPE_SUFFIX[type_code]
        elif 100 <= type_code <= 115:
            tsuf = f"BT{type_code - 100:02d}"
        else:
            return None
        disp = f"{acc}{area}{tsuf}{addr:04d}"
        if type_code == 90 and bit_or_len > 0:
            disp += f"_{bit_or_len}"
        displays.append(disp)
    return cfg_ver, displays


def _decode_cstr_field(payload, p):
    if p + 4 > len(payload):
        return None, p
    slen = struct.unpack_from("<I", payload, p)[0]
    p += 4
    if not (1 <= slen <= 128) or p + slen > len(payload):
        return None, p
    raw = payload[p:p + slen]
    p += slen
    if not raw.endswith(b"\x00"):
        return None, p
    body = raw[:-1]
    for enc in ("utf-8", "gbk"):
        try:
            return body.decode(enc), p
        except UnicodeDecodeError:
            pass
    return None, p


def _try_parse_register_table_v2_blob(raw_blob, ch_count):
    """Family A2: Delta AS500 / DVP-50MC / ES3 / SE / Schneider TM200 (cfg_ver 2000..2003 + 36B + 0x1f40)."""
    if len(raw_blob) < 40:
        return None
    payload = raw_blob[4:]
    cfg_len, cfg_ver = struct.unpack_from("<2I", payload, 0)
    if cfg_ver not in (2000, 2001, 2002, 2003) or cfg_len not in (14, 16, 18, 20, 24, 28, 32):
        return None
    tbl_off = cfg_len + 12
    if tbl_off + 8 > len(payload):
        return None
    magic, blob_cnt = struct.unpack_from("<2I", payload, tbl_off)
    if magic != 2000:
        return None
    if ch_count != 0 and ch_count != blob_cnt:
        return None
    def_off = tbl_off + 8 + blob_cnt * 36
    if def_off + 8 > len(payload):
        return None
    magic8, reg_cnt = struct.unpack_from("<2I", payload, def_off)
    if magic8 != 0x1F40 or not (1 <= reg_cnt <= 256):
        return None

    p = def_off + 8
    groups = []
    for _ in range(reg_cnt):
        _desc, p = _decode_cstr_field(payload, p)
        if _desc is None:
            return None
        letter, p = _decode_cstr_field(payload, p)
        if letter is None:
            return None
        fmt1, p = _decode_cstr_field(payload, p)
        if fmt1 is None:
            return None
        fmt2 = ""
        if p + 4 <= len(payload):
            n4 = struct.unpack_from("<I", payload, p)[0]
            if (
                2 <= n4 <= 16
                and p + 4 + n4 <= len(payload)
                and payload[p + 4:p + 4 + n4].endswith(b"\x00")
                and payload[p + 4:p + 5] == b"%"
            ):
                fmt2_raw, p2 = _decode_cstr_field(payload, p)
                if fmt2_raw is None:
                    return None
                fmt2 = fmt2_raw
                p = p2
        if p + 72 > len(payload):
            return None
        p += 72
        groups.append((letter, fmt1.replace("%.", "%0"), fmt2.replace("%.", "%0")))

    if p != len(payload):
        return None
    if ch_count == 0:
        return 2000, []

    displays = []
    rec_base = tbl_off + 8
    for i in range(blob_cnt):
        _z0, group, waddr, _raw_addr, f4, f5, _f6, access, _f8 = struct.unpack_from(
            "<9I", payload, rec_base + i * 36
        )
        if group >= len(groups) or access not in ACCESS:
            return None
        letter, fmt1, fmt2 = groups[group]
        if f4 in MODBUS_TYPE_SUFFIX:
            disp = f"{ACCESS[access]}{letter}{MODBUS_TYPE_SUFFIX[f4]}{fmt1 % waddr}"
            if f4 == 90 and f5 > 0:
                disp += f"_{f5}"
        elif 0 <= f4 <= 31 and fmt2:
            disp = f"{ACCESS[access]}{letter}_{fmt1 % waddr}_{fmt2 % f4}"
        else:
            return None
        displays.append(disp)
    return 2000, displays


def _fallback_generic_driver_blob(raw_blob, ch_count):
    """Nhánh dự phòng cho driver lạ: giữ nguyên raw_blob + toàn bộ biến, dùng nhãn tạm CH0001.."""
    cw = 0
    if len(raw_blob) >= 6:
        v16 = struct.unpack_from("<H", raw_blob, 4)[0]
        if 20000 <= v16 <= 20099:
            cw = v16
    if cw == 0 and len(raw_blob) >= 12:
        v32 = struct.unpack_from("<I", raw_blob, 8)[0]
        if 2000 <= v32 <= 2003:
            cw = 2000
    return cw, [f"CH{i + 1:04d}" for i in range(ch_count)]


def _parse_driver_blob(raw_blob, ch_count, driver_name):
    for fn in (
        _try_parse_register_table_blob,
        _try_parse_codesys_freetag_blob,
        _try_parse_opcua_blob,
        _try_parse_v20k_channel_table_blob,
        _try_parse_omron_nj_blob,
        _try_parse_modbus_32b_blob,
        _try_parse_register_table_v2_blob,
    ):
        res = fn(raw_blob, ch_count)
        if res is not None:
            return res
    raise ValueError(
        f"unsupported driver private blob for '{driver_name}' ({len(raw_blob)}B, {ch_count} ch)"
    )


def _summarize_dev_header(runtime):
    """Đọc nhẹ tên thiết bị cha/driver/số kênh để báo cảnh báo khi fallback."""
    try:
        c = Cursor(runtime)
        if c.u8() != 2:
            return None
        c.u32()
        dcnt = c.u32()
        if dcnt == 0:
            return None
        dev_type = c.u32()
        if dev_type in (0x1D, 0x1C):
            parent_name, _ = c.text(), c.text()
            c.u32()
            c.u32()  # child_count
            c.u32()  # child_type
            _, driver = c.text(), c.text()
        elif dev_type == 0x29:
            parent_name, driver = c.text(), c.text()
        else:
            return None
        c.u32()
        driver_path = c.text()
        c.u32()  # poll_ms
        c.u8()   # enabled
        _, _, ch = struct.unpack("<iII", c.take(12))
        return parent_name, driver, driver_path, ch
    except Exception:
        return None


def _emit_driver_needed(driver, driver_path, seen):
    ui = driver_path.replace("/", "\\").rsplit("\\", 1)[-1].lower()
    key = (ui, driver)
    if key not in seen:
        seen.add(key)
        print(f"DRIVER_NEEDED: {ui}|{driver}|{driver_path}")


def _emit_device_summary(entry):
    print("DEVICE_SUMMARY: " + json.dumps(entry, ensure_ascii=False))


def _parse_cdevdll_runtime(c, needed_seen):
    """Phase 1: read a CDevDll block cleanly from runtime cursor and attempt blob parse."""
    name = c.text()
    driver = c.text()
    flag_a = c.u32()
    driver_path = c.text()
    _emit_driver_needed(driver, driver_path, needed_seen)
    poll_ms = c.u32()
    enabled = c.u8()
    special_var, special_kind, ch_count = struct.unpack("<iII", c.take(12))
    channels = []
    for i in range(ch_count):
        rec = _channel_record(c)
        if rec is None:
            raise ValueError(f"expected channel {i}/{ch_count} in '{driver}' at {c.pos}")
        channels.append(rec)
    blob_len = c.u32()
    raw_blob = struct.pack("<I", blob_len) + c.take(blob_len)
    error = None
    fallback = False
    fallback_reason = ""
    try:
        config_word, displays = _parse_driver_blob(raw_blob, ch_count, driver)
    except (ValueError, IndexError, KeyError, struct.error, UnicodeError) as exc:
        config_word, displays = _fallback_generic_driver_blob(raw_blob, ch_count)
        fallback = True
        fallback_reason = str(exc)
    return {
        "name": name,
        "driver": driver,
        "flag_a": flag_a,
        "driver_path": driver_path,
        "poll_ms": poll_ms,
        "enabled": enabled,
        "special_var": special_var,
        "special_kind": special_kind,
        "ch_count": ch_count,
        "channels": channels,
        "raw_blob": raw_blob,
        "config_word": config_word,
        "displays": displays,
        "error": error,
        "fallback": fallback,
        "fallback_reason": fallback_reason,
    }


def _emit_cdevdll(item, names, mfc, is_child):
    out = bytearray()
    out += mfc.write_class("CDevDll")
    mfc.write_object()
    out += etext(item["name"]) + etext(item["driver"])
    if is_child:
        out += struct.pack("<IIIII", item["flag_a"], 1, 4, 0, 0)
    else:
        out += struct.pack("<IIIII", item["flag_a"], 0, 0, 0, 0)
    out += etext(item["driver_path"]) + struct.pack(
        "<IBI", item["poll_ms"], item["enabled"], item["config_word"]
    )

    special_var = item["special_var"]
    special_name = names.get(special_var, "") if special_var >= 0 else ""
    out += etext("通讯状态") + etext(special_name) + etext("") + etext("")
    out += struct.pack(
        "<iIiIBI", special_var, item["special_kind"], -1, 1, 0, item["ch_count"]
    )

    for (var_id, kind, deal), display in zip(item["channels"], item["displays"]):
        variable = names.get(var_id, "") if var_id >= 0 else ""
        out += _editor_channel(display, variable, var_id, kind, deal, mfc)

    out += item["raw_blob"]
    return bytes(out)


def convert_device(runtime, objdata):
    needed_seen = set()
    try:
        return _convert_device_exact(runtime, objdata, needed_seen)
    except (ValueError, IndexError, KeyError, struct.error, UnicodeError) as exc:
        info = _summarize_dev_header(runtime)
        if info:
            parent_name, driver, driver_path, ch = info
            _emit_driver_needed(driver, driver_path, needed_seen)
            _emit_device_summary({
                "parent": parent_name,
                "kind": "unknown",
                "name": "",
                "driver": driver,
                "ui": driver_path.replace("/", "\\").rsplit("\\", 1)[-1],
                "path": driver_path,
                "channels": ch,
                "conn": "",
                "status": "skipped",
                "reason": str(exc),
            })
            print(
                f"CẢNH BÁO: driver thiết bị '{driver}' ({parent_name}, {ch} kênh, "
                f"{driver_path}) chưa hỗ trợ dịch ngược tự động ({exc}) — tạm để "
                "cửa sổ thiết bị trống để khôi phục trọn vẹn cửa sổ/biến/chiến lược "
                "(thêm lại driver thủ công trong McgsPro)."
            )
        else:
            print(
                f"CẢNH BÁO: cấu trúc MCGS_DEV không tương thích bộ dịch ngược tự động "
                f"({exc}) — tạm để cửa sổ thiết bị trống để khôi phục phần còn lại."
            )
        return bytes(DOC_HEADER + b"\x00\x00")


def _convert_device_exact(runtime, objdata, needed_seen=None):
    if needed_seen is None:
        needed_seen = set()
    names = objdata_names(objdata)
    c = Cursor(runtime)
    if c.u8() != 2:
        raise ValueError("unsupported MCGS_DEV version byte")
    c.u32()                                # total size field
    device_count = c.u32()
    if device_count == 0:
        return bytes(DOC_HEADER + b"\x00\x00")

    # Phase 1: parse all top-level devices cleanly without touching MfcArchive.
    parsed = []
    for _ in range(device_count):
        dev_type = c.u32()
        if dev_type == 0x1D:               # CDevHalTcpip parent
            parent_name = c.text()
            parent_display = c.text()
            parent_flag = c.u32()
            child_count = c.u32()
            children = []
            for _ in range(child_count):
                child_type = c.u32()
                if child_type != 0x1E:
                    raise ValueError(f"unsupported child device type {child_type:#x} at {c.pos - 4}")
                children.append(_parse_cdevdll_runtime(c, needed_seen))
            ip1, ip2 = c.text(), c.text()
            fixed = c.take(12)
            tail_zero = c.u32()
            parsed.append({
                "type": 0x1D,
                "parent_name": parent_name,
                "parent_display": parent_display,
                "parent_flag": parent_flag,
                "children": children,
                "ip1": ip1,
                "ip2": ip2,
                "fixed": fixed,
                "tail_zero": tail_zero,
            })
        elif dev_type == 0x1C:             # CDevHalComm serial parent
            parent_name = c.text()
            parent_display = c.text()
            parent_flag = c.u32()
            child_count = c.u32()
            children = []
            for _ in range(child_count):
                child_type = c.u32()
                if child_type != 0x1E:
                    raise ValueError(f"unsupported child device type {child_type:#x} at {c.pos - 4}")
                children.append(_parse_cdevdll_runtime(c, needed_seen))
            rt_vals = struct.unpack("<5I", c.take(20))
            parsed.append({
                "type": 0x1C,
                "parent_name": parent_name,
                "parent_display": parent_display,
                "parent_flag": parent_flag,
                "children": children,
                "rt_vals": rt_vals,
            })
        elif dev_type == 0x29:             # Standalone CDevDll
            parsed.append({
                "type": 0x29,
                "item": _parse_cdevdll_runtime(c, needed_seen),
            })
        else:
            raise ValueError(f"unsupported top-level device type {dev_type:#x} at {c.pos - 4}")

    if c.pos != len(runtime):
        raise ValueError(f"unconsumed trailing bytes: {c.pos}/{len(runtime)}")

    # Emit full device summary + isolate any unsupported child/device without
    # discarding already-valid devices or corrupting MfcArchive IDs.
    kept = []
    for dev in parsed:
        dt = dev["type"]
        if dt in (0x1D, 0x1C):
            conn = f"{dev['ip1']} -> {dev['ip2']}" if dt == 0x1D else f"COM{dev['rt_vals'][0]}"
            kind_lbl = "TCP/IP" if dt == 0x1D else "Serial"
            ok_children = []
            for ch in dev["children"]:
                ui = ch["driver_path"].replace("/", "\\").rsplit("\\", 1)[-1]
                if ch["error"] is None:
                    ok_children.append(ch)
                    if ch.get("fallback"):
                        fb_chs = [
                            [i + 1, names.get(vid, "")]
                            for i, (vid, _, _) in enumerate(ch["channels"])
                            if vid >= 0
                        ]
                        _emit_device_summary({
                            "parent": dev["parent_name"],
                            "kind": kind_lbl,
                            "name": ch["name"],
                            "driver": ch["driver"],
                            "ui": ui,
                            "path": ch["driver_path"],
                            "channels": ch["ch_count"],
                            "conn": conn,
                            "status": "fallback",
                            "reason": ch.get("fallback_reason", ""),
                            "fallback_channels": fb_chs,
                        })
                        print(
                            f"CẢNH BÁO: thiết bị '{ch['name']}' (driver '{ch['driver']}', file {ui}, "
                            f"{ch['ch_count']} kênh, {dev['parent_name']} [{conn}]) chưa có parser riêng — "
                            "đã giữ nguyên raw_blob + đủ liên kết biến ở chế độ dự phòng (nhãn CH0001..)."
                        )
                    else:
                        _emit_device_summary({
                            "parent": dev["parent_name"],
                            "kind": kind_lbl,
                            "name": ch["name"],
                            "driver": ch["driver"],
                            "ui": ui,
                            "path": ch["driver_path"],
                            "channels": ch["ch_count"],
                            "conn": conn,
                            "status": "ok",
                            "reason": "",
                        })
                else:
                    _emit_device_summary({
                        "parent": dev["parent_name"],
                        "kind": kind_lbl,
                        "name": ch["name"],
                        "driver": ch["driver"],
                        "ui": ui,
                        "path": ch["driver_path"],
                        "channels": ch["ch_count"],
                        "conn": conn,
                        "status": "skipped",
                        "reason": ch["error"],
                    })
                    print(
                        f"CẢNH BÁO: bỏ qua riêng thiết bị '{ch['name']}' (driver '{ch['driver']}', "
                        f"file {ui}, {ch['ch_count']} kênh, {dev['parent_name']} [{conn}]) vì chưa hỗ trợ "
                        f"blob ({ch['error']}) — các thiết bị khác vẫn được giữ nguyên."
                    )
            if ok_children or not dev["children"]:
                dev_copy = dict(dev)
                dev_copy["children"] = ok_children
                kept.append(dev_copy)
        else:
            ch = dev["item"]
            ui = ch["driver_path"].replace("/", "\\").rsplit("\\", 1)[-1]
            if ch["error"] is None:
                kept.append(dev)
                if ch.get("fallback"):
                    fb_chs = [
                        [i + 1, names.get(vid, "")]
                        for i, (vid, _, _) in enumerate(ch["channels"])
                        if vid >= 0
                    ]
                    _emit_device_summary({
                        "parent": "(độc lập)",
                        "kind": "Standalone",
                        "name": ch["name"],
                        "driver": ch["driver"],
                        "ui": ui,
                        "path": ch["driver_path"],
                        "channels": ch["ch_count"],
                        "conn": "",
                        "status": "fallback",
                        "reason": ch.get("fallback_reason", ""),
                        "fallback_channels": fb_chs,
                    })
                    print(
                        f"CẢNH BÁO: thiết bị độc lập '{ch['name']}' (driver '{ch['driver']}', file {ui}, "
                        f"{ch['ch_count']} kênh) chưa có parser riêng — đã giữ nguyên raw_blob + đủ liên kết biến "
                        "ở chế độ dự phòng (nhãn CH0001..)."
                    )
                else:
                    _emit_device_summary({
                        "parent": "(độc lập)",
                        "kind": "Standalone",
                        "name": ch["name"],
                        "driver": ch["driver"],
                        "ui": ui,
                        "path": ch["driver_path"],
                        "channels": ch["ch_count"],
                        "conn": "",
                        "status": "ok",
                        "reason": "",
                    })
            else:
                _emit_device_summary({
                    "parent": "(độc lập)",
                    "kind": "Standalone",
                    "name": ch["name"],
                    "driver": ch["driver"],
                    "ui": ui,
                    "path": ch["driver_path"],
                    "channels": ch["ch_count"],
                    "conn": "",
                    "status": "skipped",
                    "reason": ch["error"],
                })
                print(
                    f"CẢNH BÁO: bỏ qua riêng thiết bị độc lập '{ch['name']}' (driver '{ch['driver']}', "
                    f"file {ui}, {ch['ch_count']} kênh) vì chưa hỗ trợ blob ({ch['error']}) — "
                    "các thiết bị khác vẫn được giữ nguyên."
                )

    if not kept:
        return bytes(DOC_HEADER + b"\x00\x00")

    # Phase 2: emit only valid devices into a clean MfcArchive.
    mfc = MfcArchive()
    out = bytearray(DOC_HEADER)
    out += struct.pack("<H", len(kept))

    for dev in kept:
        dt = dev["type"]
        if dt == 0x1D:
            out += mfc.write_class("CDevHalTcpip")
            mfc.write_object()
            out += etext(dev["parent_name"]) + etext(dev["parent_display"])
            out += struct.pack("<IIII", dev["parent_flag"], 0, 4, 0) + b"\x00\x00"
            out += struct.pack("<H", len(dev["children"]))
            for ch in dev["children"]:
                out += _emit_cdevdll(ch, names, mfc, is_child=True)
            out += b"\x00" * 6
            out += etext(dev["ip1"]) + etext(dev["ip2"]) + dev["fixed"] + struct.pack("<I", dev["tail_zero"])
        elif dt == 0x1C:
            out += mfc.write_class("CDevHalComm")
            mfc.write_object()
            out += etext(dev["parent_name"]) + etext(dev["parent_display"])
            out += struct.pack("<IIII", dev["parent_flag"], 0, 4, 0) + b"\x00\x00"
            out += struct.pack("<H", len(dev["children"]))
            for ch in dev["children"]:
                out += _emit_cdevdll(ch, names, mfc, is_child=True)
            rt0, rt1, rt2, rt3, rt4 = dev["rt_vals"]
            out += b"\x00" * 10
            out += struct.pack(
                "<16I",
                512, rt0, rt1, rt2, rt3, rt4,
                0, 0, 1, 0, 0, 0, 0, 3, 60, 0,
            )
            out += etext("") + struct.pack("<i", -1)
        elif dt == 0x29:
            out += _emit_cdevdll(dev["item"], names, mfc, is_child=False)

    return bytes(out)


# ---------------------------------------------------------------- control

# Default 3.3.6 WndControl menu prefix (796 bytes) from the
# MIT-licensed mcgs-studio skeleton; byte 310 is where the runtime
# !SysWindow menu-item tail replaces the template's 00 00.
_CTRL_PREFIX = base64.b64decode(
    "AAAAAM3MzMzMHMhA//7/H00AQwBHAFMALQBTAEUAVAAgAEQATwBDAFUATQBFAE4AVAA7AFYARQBSAFMASQBPAE4AIAAwADEALgAwADAAAQAIAP//////////////////////////////////////////AQAIAP//////////////////////////////////////////AwAIAP//////////////////////////////////////////AAAIAP/+/wD//v8A//7/AP/+/wD//v8A//7/AP/+/wD//v8ACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAD//v8BQQACAAAAAAAAAAAAAAD//v8A//7/DCEAUwB5AHMAVwBpAG4AZABvAHcAKAApAAAACAD//////////////////////////////////////////wAACAD//v8A//7/AP/+/wD//v8A//7/AP/+/wD//v8A//7/AAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAAAA//7/AUEAAAAAAAAAAAAAAAAA//7/AP/+/wAAAAgA//////////////////////////////////////////8AAAgA//7/AP/+/wD//v8A//7/AP/+/wD//v8A//7/BgCQ+lHQj0yIr3ODWP/+/wAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAABAAAAP/+/wFBAAIAAAAAAAAAAAAAAP/+/wD//v8AAAAIAP/+/wD//v8A//7/AP/+/wD//v8A//7/AP/+/wD//v8ACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAD//v8BQQABAAAAAAAAAAAAAAD//v8A//7/AAAACAD//v8A//7/AP/+/wD//v8A//7/AP/+/wD//v8A//7/AAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA//7/AUEAAwAAAAAAAAAAAAAA//7/AP/+/wAAAA=="
)


def _variant(value):
    if isinstance(value, str):
        payload = value.encode("utf-16le")
        return struct.pack("<HI", 8, len(payload)) + payload
    return struct.pack("<Hi", 3, value)


def convert_control(runtime):
    c = Cursor(runtime)
    c.u32(); c.u32()                       # 0, 0
    name = c.text()
    c.u32()                                # empty note
    title, version = c.text(), c.text()
    c.u32()                                # empty text field
    values = [c.i32() for _ in range(19)]
    menu_start = c.pos

    # Locate the startup-window record: count, name, count, id, 0,
    # window count, then window object names + window names to EOF.
    startup = None
    for off in range(menu_start, len(runtime) - 16):
        if struct.unpack_from("<I", runtime, off)[0] != 1:
            continue
        probe = Cursor(runtime, off)
        try:
            probe.u32()
            start_name = probe.text()
            if probe.u32() != 1:
                continue
            start_id = probe.u32()
            if probe.u32() != 0 or probe.u32() != 0:
                continue
            window_count = probe.u32()
            if not 0 < window_count <= 1000:
                continue
            for _ in range(window_count):
                probe.text()
            if probe.u32() != window_count:
                continue
            for _ in range(window_count):
                probe.text()
            if probe.u32() != window_count:
                continue
            for _ in range(window_count):
                probe.u32()                # window IDs
            child_count = probe.u32()
            if child_count > window_count:
                continue
            child_ids = [probe.u32() for _ in range(child_count)]
        except (ValueError, UnicodeError, struct.error):
            continue
        if probe.pos == len(runtime):
            startup = (off, start_name, start_id, child_ids)
            break
    if startup is None:
        raise ValueError("startup-window record not found in MCGS_CTRLDOC")
    menu_end, start_name, start_id, child_ids = startup

    # Validate the default menu pattern and extract the !SysWindow tail.
    texts = []
    tail = None
    off = menu_start
    while off < menu_end - 4:
        n = struct.unpack_from("<I", runtime, off)[0]
        if 0 < n <= 30 and off + 4 + n <= menu_end:
            try:
                value = runtime[off + 4:off + 4 + n].decode("utf-8")
            except UnicodeError:
                value = None
            if value and all(ch.isprintable() for ch in value):
                texts.append(value)
                if value == "!SysWindow()":
                    clen = struct.unpack_from("<I", runtime, off + 4 + n)[0]
                    if clen == 0:
                        tail = b"\x00\x00"
                    elif clen >= 6 and off + 4 + n + 4 + clen <= menu_end:
                        raw_tail = runtime[off + 4 + n:off + 4 + n + 4 + clen]
                        tail = raw_tail[:4] + raw_tail[6:]
                off += 4 + n
                continue
        off += 1
    expected = ["A", "A", "A", "!SysWindow()", "A", "A", "退出运行环境"]
    if texts != expected or tail is None:
        raise ValueError(f"customised control menu not supported: {texts!r}")

    out = bytearray(_CTRL_PREFIX[:310] + tail + _CTRL_PREFIX[312:])
    out += struct.pack("<H", 1) + etext(start_name)
    out += struct.pack("<HI", 1, start_id)
    out += struct.pack("<HH", 0, 0)        # memory windows: none
    props = [0, name, "", title, version, ""] + values
    out += struct.pack("<H", len(props))
    out += b"".join(_variant(v) for v in props)
    out += struct.pack("<H", len(child_ids)) + b"".join(
        struct.pack("<I", cid) for cid in child_ids)
    return bytes(out)


# ---------------------------------------------------------------- CLI

def main(argv):
    args = []
    check = None
    i = 1
    while i < len(argv):
        if argv[i] == "--check":
            check = Path(argv[i + 1]).read_bytes()
            i += 2
        else:
            args.append(argv[i])
            i += 1
    if not args:
        print(__doc__)
        return 2
    mode = args[0]
    if mode == "device" and len(args) == 4:
        result = convert_device(Path(args[1]).read_bytes(), Path(args[2]).read_bytes())
        out_path = Path(args[3])
    elif mode == "ctrl" and len(args) == 3:
        result = convert_control(Path(args[1]).read_bytes())
        out_path = Path(args[2])
    else:
        print(__doc__)
        return 2
    out_path.write_bytes(result)
    digest = hashlib.sha256(result).hexdigest()
    print(f"OK {mode}: {len(result)} bytes sha256={digest} -> {out_path}")
    if check is not None:
        match = result == check
        print(f"check: {'BYTE-IDENTICAL' if match else 'MISMATCH'} "
              f"(editor {len(check)} bytes sha256={hashlib.sha256(check).hexdigest()})")
        return 0 if match else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
