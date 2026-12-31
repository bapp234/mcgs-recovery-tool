#!/usr/bin/env python3
"""Reverse-convert McgsPro 3.3.6 runtime MCGS_DEV / MCGS_CTRLDOC objects
into editor WndDevice / WndControl lbObjects blobs.

Verified byte-for-byte on the supplied sample (see --check):
  MCGS_DEV     258911 -> WndDevice  449588 bytes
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

    def path(self):
        """Driver path: length excludes the final character, which is
        stored raw after the counted bytes, then a 00 00 00 01 marker."""
        raw = self.take(self.u32())
        last = self.take(1)
        marker = self.take(4)
        if marker != b"\x00\x00\x00\x01":
            raise ValueError(f"bad path marker {marker.hex()} at {self.pos}")
        return (raw + last).decode("utf-8")


def etext(value):
    """Editor MFC Unicode CString: ff fe ff <len> + UTF-16LE."""
    payload = value.encode("utf-16le")
    units = len(payload) // 2
    if units < 0xFF:
        return b"\xff\xfe\xff" + bytes([units]) + payload
    return b"\xff\xfe\xff\xff" + struct.pack("<H", units) + payload


def epath(value):
    """Editor form of the driver path quirk above."""
    return etext(value[:-1]) + value[-1].encode("utf-16le") + b"\x00\x00\x01"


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
        pointer = kind != 0xFFFFFFFF and struct.unpack_from("<I", prefix, 24)[0] == 1
        if pointer:
            for _ in range(target_count):
                read_etext(cursor)
        else:
            cursor.take(4 * target_count)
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
        header = cursor.take(8)
        if header != b"\x01\x00\x00\x00\x05\x01\x00\x00":
            raise ValueError(f"bad deal-method header {header.hex()} at {start}")
        deal = cursor.take(32)
    return var_id, kind, deal


def _editor_channel(display, variable, var_id, kind, deal, deal_index):
    out = etext(display) + etext(variable) + etext("") + etext("")
    out += struct.pack("<iIiIB", var_id, kind, -1, 1, 1 if deal else 0)
    if deal is not None:
        if deal_index == 0:
            out += b"\x01\x00\xff\xff\x00\x00\x12\x00CDevDealMethodGCZH"
            out += deal + b"\x00" * 8
        else:
            out += b"\x01\x00\x05\x80\x00\x00" + deal[2:] + b"\x00" * 8
        out += etext("#通道处理:(5)|")
    return out


def _register_definitions(blob, def_start):
    """Driver register-group definitions (106-byte records)."""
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


def _summarize_dev_header(runtime):
    """Đọc nhẹ tên thiết bị cha/driver/số kênh để báo cảnh báo khi fallback."""
    try:
        c = Cursor(runtime)
        if c.u8() != 2:
            return None
        c.u32(); c.u32(); c.u32()
        parent_name, _ = c.text(), c.text()
        c.u32(); c.u32(); c.u32()
        _, driver = c.text(), c.text()
        c.u32()
        driver_path = c.path()
        c.take(12)
        ch = 0
        while _channel_record(c) is not None:
            ch += 1
        return parent_name, driver, driver_path, ch
    except Exception:
        return None


def convert_device(runtime, objdata):
    try:
        return _convert_device_exact(runtime, objdata)
    except (ValueError, IndexError, KeyError, struct.error, UnicodeError) as exc:
        info = _summarize_dev_header(runtime)
        if info:
            parent_name, driver, driver_path, ch = info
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


def _convert_device_exact(runtime, objdata):
    names = objdata_names(objdata)
    c = Cursor(runtime)
    if c.u8() != 2:
        raise ValueError("unsupported MCGS_DEV version byte")
    c.u32()                                # total size field
    device_count = c.u32()
    if device_count == 0:
        return bytes(DOC_HEADER + b"\x00\x00")
    c.u32()                                # parent record length
    parent_name, parent_display = c.text(), c.text()
    c.u32()                                # 1
    child_count = c.u32()
    c.u32()                                # child record length
    child_name, driver = c.text(), c.text()
    c.u32()                                # 1
    driver_path = c.path()

    # First channel is the special communication-status channel.
    special_var, special_kind, special_extra = struct.unpack("<iII", c.take(12))
    channels = []
    while True:
        record = _channel_record(c)
        if record is None:
            break
        channels.append(record)
    segment_start = c.pos

    # Binary driver-config segment: header 42 + 36-byte channel
    # definitions (last one truncated to 32) + register definitions.
    # It is byte-identical in the editor blob.
    bin_header = runtime[segment_start:segment_start + 42]
    config_word = struct.unpack_from("<I", bin_header, 8)[0]
    bin_records = []
    for i in range(len(channels)):
        start = segment_start + 42 + i * 36
        bin_records.append(struct.unpack_from("<9I", runtime, start))
    def_start = segment_start + 42 + len(channels) * 36 - 4
    groups, ip_start = _register_definitions(runtime, def_start)

    out = bytearray(DOC_HEADER)
    out += struct.pack("<H", device_count)
    out += b"\xff\xff\x00\x00\x0c\x00CDevHalTcpip"
    out += etext(parent_name) + etext(parent_display)
    out += struct.pack("<IIII", 1, 0, 4, 0) + b"\x00\x00"
    out += struct.pack("<H", child_count)
    out += b"\xff\xff\x00\x00\x07\x00CDevDll"
    out += etext(child_name) + etext(driver)
    out += struct.pack("<IIIII", 1, 1, 4, 0, 0)
    out += epath(driver_path)
    out += struct.pack("<I", config_word)

    out += etext("通讯状态") + etext(names[special_var]) + etext("") + etext("")
    out += struct.pack("<iIiIB", special_var, special_kind, -1, 1, 0)
    out += struct.pack("<I", special_extra)

    deal_index = 0
    for (var_id, kind, deal), fields in zip(channels, bin_records):
        group, address, _enc, type_code, length, _z, access, _one, _z2 = fields
        letter, fmt = groups[group]
        display = ACCESS[access] + letter + TYPE_SUFFIX[type_code] + (fmt % address)
        if type_code == 90:                # STR
            display += f"_{length}"
        variable = names.get(var_id, "") if var_id >= 0 else ""
        out += _editor_channel(display, variable, var_id, kind, deal, deal_index)
        if deal is not None:
            deal_index += 1

    # Identical binary segment + register definitions, then 6 zero
    # bytes before the IP pair / optional second (OPC UA) device.
    out += runtime[segment_start:ip_start] + b"\x00" * 6

    c.pos = ip_start
    ip1, ip2 = c.text(), c.text()
    fixed = c.take(12)
    tail_zero = c.u32()
    out += etext(ip1) + etext(ip2) + fixed + struct.pack("<I", tail_zero)
    if child_count == 1 and c.pos == len(runtime):
        return bytes(out)

    c.u32()                                # record length
    opc_name, opc_driver = c.text(), c.text()
    c.u32()                                # 1
    opc_path = c.path()
    opc_special_var, opc_special_kind, opc_extra = struct.unpack("<iII", c.take(12))
    opc_channels = []
    while True:
        record = _channel_record(c)
        if record is None:
            break
        opc_channels.append(record)
    suffix_start = c.pos

    # OPC channel display names live in the suffix text list:
    # entries of (identifier#type#0#0, identifier, type) then XML/cert.
    displays = []
    probe = Cursor(runtime, suffix_start + 16)  # suffix header
    while len(displays) < len(opc_channels):
        probe.text()
        displays.append(probe.text())
        probe.u32()

    out += b"\x03\x80"                    # CDevDll class reference
    out += etext(opc_name) + etext(opc_driver)
    out += struct.pack("<I", 1) + b"\x00" * 16
    out += epath(opc_path)
    out += b"\xff\xff\xff\xff" + etext("通讯状态") + etext("") + etext("") + etext("")
    out += struct.pack("<iIiIB", opc_special_var, opc_special_kind, -1, 1, 0)
    out += struct.pack("<I", opc_extra)
    for (var_id, kind, deal), display in zip(opc_channels, displays):
        if deal is not None:
            raise ValueError("OPC deal-method channel not supported")
        variable = names.get(var_id, "") if var_id >= 0 else ""
        out += _editor_channel(display, variable, var_id, kind, None, 0)
    out += runtime[suffix_start:]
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
                    raw_tail = runtime[off + 4 + n:off + 4 + n + 44]
                    tail = raw_tail[:4] + raw_tail[6:]
                off += 4 + n
                continue
        off += 1
    expected = ["A", "A", "A", "!SysWindow()", "A", "A", "退出运行环境"]
    if texts != expected or tail is None or len(tail) != 42:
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
