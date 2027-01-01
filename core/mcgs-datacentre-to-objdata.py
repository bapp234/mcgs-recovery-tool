#!/usr/bin/env python3
"""Convert runtime MCGS_DATACENTRE to editor System.ObjData.

Verified on the supplied McgsPro 3.3.6 sample: 6,446 variables parsed
exactly to EOF and the converted ObjData matched the sample .MCP blob
byte-for-byte (904,454 bytes).
"""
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
            raise ValueError(f"Unexpected EOF at {self.pos}, need {n} bytes")
        chunk = self.buf[self.pos:end]
        self.pos = end
        return chunk

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]


def runtime_text(cursor):
    return cursor.take(cursor.u32()).decode("utf-8")


def editor_text(value):
    payload = value.encode("utf-16le")
    units = len(payload) // 2
    if units < 0xFF:
        return b"\xff\xfe\xff" + bytes([units]) + payload
    return b"\xff\xfe\xff\xff" + struct.pack("<H", units) + payload


def convert(blob):
    if len(blob) < 17:
        raise ValueError("MCGS_DATACENTRE is too short")
    count = struct.unpack_from("<I", blob, 5)[0]
    cursor = Cursor(blob, 17)
    records = []
    id_to_name = {}

    for _ in range(count):
        name = runtime_text(cursor)
        note = runtime_text(cursor)
        unit = runtime_text(cursor)
        record_start = cursor.pos
        kind = cursor.u32()

        mid = Cursor(blob, record_start + 36)
        mid_text = runtime_text(mid)
        initial_cursor = Cursor(blob, mid.pos + 28)
        initial = runtime_text(initial_cursor)
        prefix = blob[record_start:initial_cursor.pos + 24]
        cursor.pos = initial_cursor.pos + 24

        member_count = cursor.u32()
        members = [cursor.u32() for _ in range(member_count)]
        alarm_on = cursor.u32()
        alarms = []
        if alarm_on:
            for _ in range(cursor.u32()):
                alarms.append((cursor.take(40), runtime_text(cursor)))
        target_count = cursor.u32()
        target_ids = [cursor.u32() for _ in range(target_count)]

        native_id = struct.unpack_from("<I", prefix, len(prefix) - 12)[0]
        id_to_name[native_id] = name
        records.append((
            name, note, unit, kind, mid_text, initial, prefix,
            member_count, members, alarm_on, alarms, target_count, target_ids,
        ))

    if cursor.pos != len(blob):
        raise ValueError(f"Parsed to {cursor.pos}, expected EOF {len(blob)}")

    body = bytearray()
    for (
        name, note, unit, kind, mid_text, initial, prefix,
        member_count, members, alarm_on, alarms, target_count, target_ids,
    ) in records:
        mid_raw_len = 4 + len(mid_text.encode("utf-8"))
        initial_raw_len = 4 + len(initial.encode("utf-8"))
        editor_prefix = (
            prefix[:36]
            + editor_text(mid_text)
            + prefix[36 + mid_raw_len:36 + mid_raw_len + 28]
            + editor_text(initial)
            + prefix[36 + mid_raw_len + 28 + initial_raw_len:]
        )

        flag24, idx_var_id = struct.unpack_from("<2I", prefix, 24)
        pointer = kind != 0xFFFFFFFF and flag24 == 1
        index_name = (
            id_to_name.get(idx_var_id, "")
            if pointer and idx_var_id != 0xFFFFFFFF
            else ""
        )

        extension = struct.pack("<I", member_count)
        extension += b"".join(struct.pack("<I", value) for value in members)
        extension += struct.pack("<I", alarm_on)
        if alarm_on:
            extension += struct.pack("<I", len(alarms))
            extension += b"".join(fixed + editor_text(label) for fixed, label in alarms)
        extension += struct.pack("<I", target_count)
        extension += b"".join(editor_text(id_to_name.get(tid, "")) for tid in target_ids)
        extension += editor_text(index_name)

        body += editor_text(name) + editor_text(note) + editor_text(unit)
        body += editor_prefix + extension

    return struct.pack("<fII", 12.0, len(body) + 4, count) + bytes(body)


def main():
    if len(sys.argv) != 3:
        print("Usage: python mcgs-datacentre-to-objdata.py 00-MCGS_DATACENTRE.bin ObjData.bin")
        return 2
    source = Path(sys.argv[1]).read_bytes()
    result = convert(source)
    Path(sys.argv[2]).write_bytes(result)
    print(f"OK: {len(source)} -> {len(result)} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
