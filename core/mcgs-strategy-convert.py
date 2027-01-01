#!/usr/bin/env python3
"""Reverse-convert runtime MCGS_STGY to editor strategy/trigger blobs.

Runtime grammar verified against the supplied McgsPro 3.3.6 sample:
5-byte header, strategy count, strategy bodies (rows/cells/conditions/actions
with compiled bytecode), name/id/flag, then trigger records to EOF.

Action source and condition expression text are decompiled from the
compiled bytecode (see the decompiler section below) when the variable
table (DATACENTRE), function index and window table are supplied;
comments/blank lines in the original source, custom action labels/state,
strategy comments and two strategy tail words are editor-only and are
reconstructed with editor defaults.  A script that fails to decompile
keeps its bytecode and gets empty source, as before.  Compiled bytecode
and all runtime fields are always preserved verbatim.
Editor MFC archive layout follows the MIT-licensed mcgs-studio reference.

Usage:
  mcgs-strategy-convert.py <MCGS_STGY.bin> <out_dir> \
      [--objects-dir <runtime objects dir>]   # DATACENTRE + function
                                              # index + window names
      [--function-index <Script_FunctionIndex.bin>]
      [--datacentre <MCGS_DATACENTRE.bin>]
      [--check-blobs <mcp-blobs/blobs dir>]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Node:
    class_name: str
    fields: dict[str, Any] = field(default_factory=dict)
    schema: int = 0


class Cursor:
    def __init__(self, data: bytes, pos: int = 0):
        self.data, self.pos = data, pos

    def take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise ValueError(f"Unexpected EOF at {self.pos}, need {count}")
        out = self.data[self.pos:self.pos + count]
        self.pos += count
        return out

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def text(self) -> str:
        return self.take(self.u32()).decode("utf-8")


class Writer:
    """Minimal MFC CArchive writer for the strategy/trigger classes."""

    def __init__(self):
        self.data = bytearray()
        self.classes: dict[tuple[str, int], int] = {}
        self.objects: dict[int, int] = {}
        self.next_index = 1

    def put(self, data: bytes):
        self.data.extend(data)

    def u8(self, value: int):
        self.put(struct.pack("<B", value))

    def u16(self, value: int):
        self.put(struct.pack("<H", value))

    def u32(self, value: int):
        self.put(struct.pack("<I", value & 0xFFFFFFFF))

    def count(self, value: int):
        if value < 0xFFFF:
            self.u16(value)
        else:
            self.u16(0xFFFF)
            self.u32(value)

    def string(self, value: str):
        encoded = value.encode("utf-16le")
        length = len(encoded) // 2
        self.put(b"\xff\xfe\xff")
        if length < 0xFF:
            self.u8(length)
        elif length < 0xFFFF:
            self.u8(0xFF)
            self.u16(length)
        else:
            self.u8(0xFF)
            self.u16(0xFFFF)
            self.u32(length)
        self.put(encoded)

    def byte_array(self, value: bytes):
        self.count(len(value))
        self.put(value)

    def array(self, values: list[Node]):
        self.count(len(values))
        for value in values:
            self.object(value)

    def object(self, node: Node):
        if id(node) in self.objects:
            self.u16(self.objects[id(node)])
            return
        key = (node.class_name, node.schema)
        if key in self.classes:
            self.u16(0x8000 | self.classes[key])
        else:
            self.classes[key] = self.next_index
            self.next_index += 1
            self.u16(0xFFFF)
            self.u16(node.schema)
            name = node.class_name.encode("ascii")
            self.u16(len(name))
            self.put(name)
        self.objects[id(node)] = self.next_index
        self.next_index += 1
        write_fields(self, node)


def write_fields(writer: Writer, node: Node):
    f = node.fields
    if node.class_name == "CStrategyBlock":
        writer.array(f["rows"])
        metadata = Writer()
        metadata.string(f["name"])
        metadata.string(f["comment"])
        for word in f["tail_words"]:
            metadata.u32(word)
        writer.u32(len(metadata.data))
        writer.u32(0)
        writer.put(metadata.data)
    elif node.class_name == "CStrategyRow":
        writer.array(f["cells"])
    elif node.class_name == "CStrategyCell":
        writer.array(f["conditions"])
        writer.array(f["actions"])
    elif node.class_name in ("CStgyConnIF", "CStgyFuncProg"):
        writer.u32(f["state_word"])
        writer.string(f["label"])
        writer.byte_array(f["compiled"])
        writer.string(f["expression"] if node.class_name == "CStgyConnIF" else f["source"])
    elif node.class_name.startswith("CTrigger"):
        writer.u32(f["trigger_id"])
        writer.u32(f["strategy_id"])
        writer.u32(f["trigger_type"])
        writer.string(f["note"])
        for word in f["common_tail"]:
            writer.u32(word)
        if node.class_name == "CTriggerLoop":
            for word in f["loop_tail"]:
                writer.u32(word)
        elif node.class_name == "CTriggerEvent":
            writer.byte_array(f["event_cache"])
            writer.string(f["event_expression"])
            for word in f["event_words"]:
                writer.u32(word)
        elif node.class_name == "CTriggerKey":
            for word in f["key_words"]:
                writer.u32(word)
        elif node.class_name == "CTriggerAlarm":
            for word in f["alarm_head"]:
                writer.u32(word)
            writer.string(f["alarm_expr"])
            for word in f["alarm_tail"]:
                writer.u32(word)
        elif node.class_name == "CTriggerInterrupt":
            writer.u32(f["interrupt_id"])
    else:
        raise ValueError(f"Unsupported class {node.class_name}")


TRIGGER_CLASSES = {
    2: "CTriggerUser",
    3: "CTriggerStart",
    4: "CTriggerEnd",
    5: "CTriggerKey",
    6: "CTriggerLoop",
    7: "CTriggerEvent",
    8: "CTriggerAlarm",
    9: "CTriggerInterrupt",
}

DEFAULT_NOTES = {
    0: "当系统启动时运行",
    1: "当系统退出前运行",
    2: "按照设定的时间循环运行",
    3: "当用户触发时运行",
    4: "当确定的条件满足时运行",
    5: "当按键触发时运行",
    6: "当报警产生时运行",
    7: "当中断触发时运行",
}


def parse_function_index(data: bytes) -> list[dict[str, Any]]:
    cursor = Cursor(data)
    functions = []
    for _ in range(cursor.u32()):
        name = cursor.text()
        function_id = cursor.u32()
        args = [cursor.u32() for _ in range(cursor.u32())]
        functions.append({
            "name": name,
            "id": function_id,
            "arg_types": args,
            "return_type": cursor.u32(),
        })
    tail = cursor.take(len(data) - cursor.pos)
    if tail not in (b"", b"\x01\x00\x00\x00"):
        raise ValueError(f"Unknown Script_FunctionIndex tail: {tail.hex()}")
    return functions

# --------------------------------------------------------------------------
# Script / expression decompiler
#
# Compiled form (verified against the McgsPro 3.3.6 sample: 9 strategy
# actions, button scripts whose source is also in runtime, window event
# scripts, animation/condition expressions):
#
#   script:     12 zero bytes, token stream, 0x01 end
#   event script (CEventDispatch in window controls): 8 zero bytes,
#               token stream, 0x01 end, 4 zero bytes
#   expression: 20-byte header u32s (t,0,1,t,0) with t=3 numeric / 4 string,
#               token stream, 0x2c/0x2d return + u32 0, 0x01 end
#
# Tokens (stack machine):
#   0x00 pop/discard        0x01 end            0x02 jump i32 (else)
#   0x03 jump-if-false i32  (IF)                0x05 object call (below)
#   0x07 function call: func_id u32, return-type u32, argc u32
#        (id/arg types from Script_FunctionIndex; return-type 0=void,
#         2=int, 3=float/bool, 4=string)
#   0x0a push variable reference i32 (by-ref argument, e.g. !SaveData)
#   0x11 push int i32       0x12 push float f64 (inferred, unverified)
#   0x13 push string u32 length + UTF-8
#   0x25/0x26/0x27 push variable i32 (int/bool, float, string);
#        id = DATACENTRE index, negative = system variable
#   0x3d/0x3e/0x3f assign to variable i32 (int, float, string)
#   0x47 int->float, 0x4a float->int conversions (no source text)
#   0x48 logical combine (closes an AND/OR short-circuit)
#   0x4c/0x4d/0x4e '+', 0x50/0x51 '-', 0x54/0x55 '*', 0x58/0x59 '/'
#        (int/float/string variants; '*'/'/' inferred from the pattern)
#   comparisons, base+0/1/2 = int/float/string:
#        0x5d '<', 0x61 '>', 0x65 '=', 0x69 '<=', 0x6d '>=', 0x71 '<>'
#        ('<=' inferred; the rest observed)
#   0x74 jump-if-true i32 (OR short-circuit), 0x75 jump-if-false (AND)
#   0x76 NOT
# Object call 0x05: kind u32, depth u8, (depth-1) ids u32, method u32,
#   return-type u8, 8 zero bytes.  Observed: kind 0 depth 2 window id,
#   method 0/1 = 用户窗口.<name>.Open()/.Close(); kind 4 depth 2 variable
#   id, method 0 = <group>.SaveData(); kind 5 depth 3 window id + control
#   index, method 17 = 用户窗口.<name>.控件<n>.Refresh().
#
# Anything outside this grammar raises DecompileError; callers keep the
# compiled bytecode and emit empty source (the previous behaviour), so a
# failed decompile never loses runtime data.  Comments, blank lines,
# original spacing/casing and custom labels are editor-only and cannot
# be recovered; the output is semantically equivalent source.
# --------------------------------------------------------------------------

SYSTEM_VARIABLES = {
    -1: "$Year", -2: "$Month", -3: "$Day", -4: "$Hour",
    -5: "$Minute", -6: "$Second", -13: "$username",
}

# Fallback only, used when no Script_FunctionIndex is supplied.  Ids and
# arg types as observed in the sample index; a supplied index always wins.
DEFAULT_FUNCTIONS = [
    {"name": "!RecipeLoadByNum", "id": 0, "arg_types": [8, 3], "return_type": 3},
    {"name": "!RecipeGetValueFrom", "id": 1, "arg_types": [8, 264], "return_type": 3},
    {"name": "!RecipeSave", "id": 2, "arg_types": [8], "return_type": 3},
    {"name": "!LogOn", "id": 3, "arg_types": [], "return_type": 4},
    {"name": "!LogOff", "id": 4, "arg_types": [], "return_type": 4},
    {"name": "!ChangePassword", "id": 5, "arg_types": [], "return_type": 4},
    {"name": "!Format", "id": 6, "arg_types": [4, 8], "return_type": 8},
    {"name": "!RecipeLoad", "id": 7, "arg_types": [8], "return_type": 3},
    {"name": "!SetCurrentLanguageIndex", "id": 8, "arg_types": [3], "return_type": 3},
    {"name": "!SetDevice", "id": 9, "arg_types": [262, 3, 8], "return_type": 4},
    {"name": "!Str", "id": 10, "arg_types": [4], "return_type": 8},
    {"name": "!TimeGetCurrentTime", "id": 11, "arg_types": [], "return_type": 3},
    {"name": "!GetLastMouseActionTime", "id": 12, "arg_types": [], "return_type": 3},
    {"name": "!GetCurrentUser", "id": 13, "arg_types": [], "return_type": 8},
    {"name": "!SilentLogOff", "id": 14, "arg_types": [], "return_type": 24},
    {"name": "!SaveData", "id": 15, "arg_types": [264], "return_type": 4},
    {"name": "!SaveSingleDataInit", "id": 16, "arg_types": [264], "return_type": 4},
    {"name": "!FlushDataInitValueToDisk", "id": 17, "arg_types": [], "return_type": 4},
]


class DecompileError(ValueError):
    pass


def load_var_names(datacentre: bytes) -> list[str]:
    """Variable names in DATACENTRE order; index == bytecode variable id."""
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
        raise DecompileError(f"DATACENTRE parsed to {pos}, EOF {len(datacentre)}")
    return names


def load_window_names(objects_dir) -> dict[int, str]:
    """Window id -> name from runtime MCGS_WND_* object headers."""
    windows = {}
    for path in sorted(Path(objects_dir).glob("*.bin")):
        if "MCGS_WND_" not in path.name or ".raw." in path.name:
            continue
        data = path.read_bytes()
        if len(data) < 8:
            continue
        window_id = struct.unpack_from("<I", data, 0)[0]
        name_len = struct.unpack_from("<I", data, 4)[0]
        if 0 < name_len <= 256 and 8 + name_len <= len(data):
            try:
                windows[window_id] = data[8:8 + name_len].decode("utf-8")
            except UnicodeDecodeError:
                pass
    return windows


_BINARY_OPS = {}
for _base, _op in ((0x4C, "+"), (0x50, "-"), (0x54, "*"), (0x58, "/")):
    for _delta in range(3):
        _BINARY_OPS[_base + _delta] = _op
_BINARY_OPS[0x53] = "*"
_BINARY_OPS[0x57] = "/"
for _base, _op in ((0x5D, "<"), (0x61, ">"), (0x65, "="),
                   (0x69, "<="), (0x6D, ">="), (0x71, "<>")):
    for _delta in range(3):
        _BINARY_OPS[_base + _delta] = _op
_LOCAL_TYPES = {
    2: "INTEGER", 3: "DOUBLE", 4: "STRING",
    6: "INTEGER", 7: "DOUBLE", 8: "STRING",
}
_PRECEDENCE = {"OR": 1, "AND": 2, "<": 4, ">": 4, "=": 4, "<=": 4,
               ">=": 4, "<>": 4, "+": 5, "-": 5, "*": 6, "/": 6}


def _render(node, parent_prec=0, right_of=None):
    kind = node[0]
    if kind == "atom":
        return node[1]
    if kind == "str":
        if '"' in node[1] or "\n" in node[1]:
            raise DecompileError(f"unquotable string literal {node[1]!r}")
        return '"' + node[1] + '"'
    if kind == "not":
        text = "NOT " + _render(node[1], 3)
        return f"({text})" if parent_prec > 3 else text
    if kind == "bin":
        _, op, left, right = node
        prec = _PRECEDENCE[op]
        text = (f"{_render(left, prec)} {op} "
                f"{_render(right, prec, right_of=op)}")
        if prec < parent_prec or (prec == parent_prec and right_of
                                  and right_of != op):
            return f"({text})"
        if prec == parent_prec and right_of in ("-", "/", "<", ">", "=",
                                                 "<=", ">=", "<>"):
            return f"({text})"
        return text
    raise DecompileError(f"bad AST node {node!r}")


class _Decompiler:
    def __init__(self, var_names, functions, window_names):
        self.var_names = var_names or []
        if functions is None:
            functions = DEFAULT_FUNCTIONS
        if isinstance(functions, dict):
            self.functions = functions
        else:
            self.functions = {f["id"]: f for f in functions}
        self.window_names = window_names or {}

    def var_name(self, var_id):
        if var_id in SYSTEM_VARIABLES:
            return SYSTEM_VARIABLES[var_id]
        if 0 <= var_id < len(self.var_names):
            return self.var_names[var_id]
        raise DecompileError(f"variable id {var_id} not in table")

    def tokenize(self, data, pos, trailing_zeros=0):
        """[(offset, opcode, operands, next_offset)] up to and incl. end."""
        instrs = []
        while True:
            if pos >= len(data):
                raise DecompileError("bytecode ends without 0x01")
            start, op = pos, data[pos]
            pos += 1
            if op in (0x00, 0x01, 0x47, 0x48, 0x4A, 0x76) or op in _BINARY_OPS:
                operands = ()
            elif op in (0x02, 0x03, 0x04, 0x74, 0x75, 0x0A, 0x11,
                        0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
                        0x25, 0x26, 0x27, 0x3D, 0x3E, 0x3F,
                        0x2C, 0x2D, 0x2E, 0x2F, 0x30, 0x31):
                if pos + 4 > len(data):
                    raise DecompileError(f"truncated operand at {start}")
                operands = (struct.unpack_from("<i", data, pos)[0],)
                pos += 4
            elif op == 0x12:    # float constant, inferred f64
                if pos + 8 > len(data):
                    raise DecompileError(f"truncated float at {start}")
                operands = (struct.unpack_from("<d", data, pos)[0],)
                pos += 8
            elif op == 0x13:
                if pos + 4 > len(data):
                    raise DecompileError(f"truncated string at {start}")
                length = struct.unpack_from("<I", data, pos)[0]
                pos += 4
                if pos + length > len(data):
                    raise DecompileError(f"truncated string at {start}")
                operands = (data[pos:pos + length].decode("utf-8"),)
                pos += length
            elif op == 0x07:
                if pos + 12 > len(data):
                    raise DecompileError(f"truncated call at {start}")
                operands = struct.unpack_from("<3I", data, pos)
                pos += 12
            elif op == 0x05:
                if pos + 5 > len(data):
                    raise DecompileError(f"truncated object call at {start}")
                kind = struct.unpack_from("<I", data, pos)[0]
                depth = data[pos + 4]
                pos += 5
                if depth < 2 or depth > 4:
                    raise DecompileError(f"object call depth {depth} at {start}")
                ids = struct.unpack_from(f"<{depth - 1}I", data, pos)
                pos += 4 * (depth - 1)
                if pos + 13 > len(data):
                    raise DecompileError(f"truncated object call at {start}")
                method = struct.unpack_from("<I", data, pos)[0]
                ret_type = data[pos + 4]
                tail = data[pos + 5:pos + 13]
                pos += 13
                if tail != b"\x00" * 8:
                    raise DecompileError(f"object call tail {tail.hex()} at {start}")
                operands = (kind, depth, ids, method, ret_type)
            elif op == 0x0B:
                if pos + 5 > len(data):
                    raise DecompileError(f"truncated object ref at {start}")
                kind = struct.unpack_from("<i", data, pos)[0]
                depth = data[pos + 4]
                pos += 5
                if depth < 1 or depth > 4 or pos + 4 * depth > len(data):
                    raise DecompileError(f"object ref depth {depth} at {start}")
                ids = struct.unpack_from(f"<{depth}I", data, pos)
                pos += 4 * depth
                operands = (kind, depth, ids)
            else:
                raise DecompileError(f"unknown opcode {op:#04x} at {start}")
            instrs.append((start, op, operands, pos))
            if op == 0x01:
                if data[pos:] != b"\x00" * trailing_zeros:
                    raise DecompileError(
                        f"trailing bytes after end at {pos}/{len(data)}")
                return instrs

    def object_ref(self, operands):
        kind, depth, ids = operands
        if kind == -1 and depth == 1:
            name = self.window_names.get(ids[0])
            if name is None:
                raise DecompileError(f"window id {ids[0]} not in table")
            return ("atom", name)
        raise DecompileError(
            f"unknown object ref kind={kind} depth={depth} ids={ids}")

    def object_call(self, operands):
        kind, depth, ids, method, _ret = operands
        if kind == 0 and depth == 2 and method in (0, 1):
            name = self.window_names.get(ids[0])
            if name is None:
                raise DecompileError(f"window id {ids[0]} not in table")
            return f"用户窗口.{name}.{'Open' if method == 0 else 'Close'}()"
        if kind == 4 and depth == 2 and method == 0:
            return f"{self.var_name(ids[0])}.SaveData()"
        if kind == 5 and depth == 3 and method == 17:
            name = self.window_names.get(ids[0])
            if name is None:
                raise DecompileError(f"window id {ids[0]} not in table")
            return f"用户窗口.{name}.控件{ids[1]}.Refresh()"
        raise DecompileError(
            f"unknown object call kind={kind} depth={depth} "
            f"ids={ids} method={method}")

    def function_call(self, operands, stack):
        func_id, _ret_type, argc = operands
        func = self.functions.get(func_id)
        if func is None:
            raise DecompileError(f"function id {func_id} not in table")
        if argc > len(stack):
            raise DecompileError(f"call argc {argc} exceeds stack")
        args = stack[len(stack) - argc:] if argc else []
        del stack[len(stack) - argc:]
        arg_types = func.get("arg_types") or []
        rendered = []
        for i, arg in enumerate(args):
            # Arg type 262 is an unquoted object/device name pushed as a
            # string literal, e.g. !SetDevice(通用TCPIP父设备0,6,...).
            if i < len(arg_types) and arg_types[i] == 262 and arg[0] == "str":
                rendered.append(arg[1])
            else:
                rendered.append(_render(arg))
        return ("atom", f"{func['name']}({','.join(rendered)})")

    def _eval_expr_tokens(self, sub_instrs):
        """Evaluate a slice of expression tokens (used for WHILE condition)."""
        stack, pending = [], []
        for offset, op, operands, _nxt in sub_instrs:
            if op in (0x25, 0x26, 0x27, 0x0A):
                stack.append(("atom", self.var_name(operands[0])))
            elif op in (0x14, 0x15, 0x16):
                stack.append(("atom", f"_L{operands[0]}"))
            elif op in (0x17, 0x18, 0x19):
                if not stack:
                    raise DecompileError(f"local array index on empty stack at {offset}")
                idx_expr = stack.pop()
                stack.append(("atom", f"_L{operands[0]}[{_render(idx_expr)}]"))
            elif op == 0x11:
                stack.append(("atom", str(operands[0])))
            elif op == 0x12:
                stack.append(("atom", repr(operands[0])))
            elif op == 0x13:
                stack.append(("str", operands[0]))
            elif op in (0x47, 0x4A):
                if not stack:
                    raise DecompileError(f"conversion on empty stack at {offset}")
            elif op in _BINARY_OPS:
                if len(stack) < 2:
                    raise DecompileError(f"binary op on short stack at {offset}")
                right, left = stack.pop(), stack.pop()
                stack.append(("bin", _BINARY_OPS[op], left, right))
            elif op == 0x76:
                if not stack:
                    raise DecompileError(f"NOT on empty stack at {offset}")
                stack.append(("not", stack.pop()))
            elif op in (0x74, 0x75):
                if not stack:
                    raise DecompileError(f"logical jump on empty stack at {offset}")
                pending.append("OR" if op == 0x74 else "AND")
            elif op == 0x48:
                if not pending or len(stack) < 2:
                    raise DecompileError(f"logical combine mismatch at {offset}")
                right, left = stack.pop(), stack.pop()
                stack.append(("bin", pending.pop(), left, right))
            elif op == 0x07:
                stack.append(self.function_call(operands, stack))
            elif op == 0x0B:
                stack.append(self.object_ref(operands))
            else:
                raise DecompileError(
                    f"opcode {op:#04x} not valid in WHILE condition at {offset}")
        if len(stack) != 1 or pending:
            raise DecompileError("WHILE condition stack depth mismatch")
        return _render(stack[0])

    def parse_block(self, instrs, index, end_offset, depth, loop_exit=None):
        """Statements in [index, end_offset) -> (lines, next_index)."""
        lines = []
        indent = "\t" * depth
        while index < len(instrs) and instrs[index][0] < end_offset:
            start = instrs[index][0]
            stack, pending = [], []
            while True:
                if index >= len(instrs) or instrs[index][0] >= end_offset:
                    raise DecompileError(f"unterminated statement at {start}")
                offset, op, operands, nxt = instrs[index]
                index += 1
                if op in (0x25, 0x26, 0x27, 0x0A):
                    stack.append(("atom", self.var_name(operands[0])))
                elif op in (0x14, 0x15, 0x16):
                    stack.append(("atom", f"_L{operands[0]}"))
                elif op in (0x17, 0x18, 0x19):
                    if not stack:
                        raise DecompileError(f"local array index on empty stack at {offset}")
                    idx_expr = stack.pop()
                    stack.append(("atom", f"_L{operands[0]}[{_render(idx_expr)}]"))
                elif op == 0x11:
                    stack.append(("atom", str(operands[0])))
                elif op == 0x12:
                    value = operands[0]
                    stack.append(("atom", repr(value)))
                elif op == 0x13:
                    stack.append(("str", operands[0]))
                elif op in (0x47, 0x4A):
                    if not stack:
                        raise DecompileError(f"conversion on empty stack at {offset}")
                elif op in _BINARY_OPS:
                    if len(stack) < 2:
                        raise DecompileError(f"binary op on short stack at {offset}")
                    right, left = stack.pop(), stack.pop()
                    stack.append(("bin", _BINARY_OPS[op], left, right))
                elif op == 0x76:
                    if not stack:
                        raise DecompileError(f"NOT on empty stack at {offset}")
                    stack.append(("not", stack.pop()))
                elif op in (0x74, 0x75):
                    if not stack:
                        raise DecompileError(f"logical jump on empty stack at {offset}")
                    pending.append("OR" if op == 0x74 else "AND")
                elif op == 0x48:
                    if not pending or len(stack) < 2:
                        raise DecompileError(f"logical combine mismatch at {offset}")
                    right, left = stack.pop(), stack.pop()
                    stack.append(("bin", pending.pop(), left, right))
                elif op == 0x07:
                    was_empty = not stack
                    stack.append(self.function_call(operands, stack))
                    if operands[1] == 0:    # void call: statement complete
                        if not was_empty or pending:
                            raise DecompileError(f"void call in expression at {offset}")
                        lines.append(indent + _render(stack.pop()))
                        break
                elif op == 0x0B:
                    stack.append(self.object_ref(operands))
                elif op == 0x05:
                    if stack or pending:
                        raise DecompileError(f"object call in expression at {offset}")
                    lines.append(indent + self.object_call(operands))
                    break
                elif op in (0x3D, 0x3E, 0x3F):
                    if len(stack) != 1 or pending:
                        raise DecompileError(f"assign stack depth at {offset}")
                    lines.append(
                        f"{indent}{self.var_name(operands[0])}={_render(stack.pop())}")
                    break
                elif op in (0x2C, 0x2D, 0x2E):
                    if len(stack) != 1 or pending:
                        raise DecompileError(f"local assign stack depth at {offset}")
                    lines.append(
                        f"{indent}_L{operands[0]}={_render(stack.pop())}")
                    break
                elif op in (0x2F, 0x30, 0x31):
                    if len(stack) != 2 or pending:
                        raise DecompileError(f"local array assign stack depth at {offset}")
                    idx_expr = stack.pop()
                    val_expr = stack.pop()
                    lines.append(
                        f"{indent}_L{operands[0]}[{_render(idx_expr)}]={_render(val_expr)}")
                    break
                elif op == 0x00:    # discard call result
                    if len(stack) != 1 or pending:
                        raise DecompileError(f"pop stack depth at {offset}")
                    lines.append(indent + _render(stack.pop()))
                    break
                elif op == 0x02:
                    if stack or pending:
                        raise DecompileError(f"jump 0x02 on non-empty stack at {offset}")
                    target = nxt + operands[0]
                    if loop_exit is not None and target == loop_exit:
                        lines.append(f"{indent}BREAK")
                        break
                    if target > nxt and target < end_offset:
                        cond_start_idx = None
                        for k in range(index, len(instrs)):
                            if instrs[k][0] == target:
                                cond_start_idx = k
                                break
                        if cond_start_idx is None:
                            raise DecompileError(f"WHILE condition target {target} not found at {offset}")
                        cond_end_idx = None
                        for j in range(cond_start_idx, len(instrs)):
                            if instrs[j][3] > end_offset:
                                break
                            if instrs[j][1] == 0x04 and instrs[j][3] + instrs[j][2][0] == nxt:
                                cond_end_idx = j
                                break
                        if cond_end_idx is None:
                            raise DecompileError(f"unmatched jump 0x02 at {offset} -> {target}")
                        loop_end = instrs[cond_end_idx][3]
                        cond_str = self._eval_expr_tokens(instrs[cond_start_idx:cond_end_idx])
                        lines.append(f"{indent}WHILE {cond_str}")
                        body, body_end_idx = self.parse_block(
                            instrs, index, target, depth + 1, loop_exit=loop_end)
                        if body_end_idx != cond_start_idx:
                            raise DecompileError(
                                f"WHILE body ended at {body_end_idx} != {cond_start_idx}")
                        lines.extend(body)
                        lines.append(f"{indent}ENDWHILE")
                        index = cond_end_idx + 1
                        break
                    raise DecompileError(f"unhandled jump 0x02 at {offset} -> {target}")
                elif op == 0x03:    # IF condition jump-if-false
                    if len(stack) != 1 or pending:
                        raise DecompileError(f"IF condition stack depth at {offset}")
                    condition = _render(stack.pop())
                    then_end = nxt + operands[0]
                    if operands[0] < 0 or then_end > end_offset:
                        raise DecompileError(f"IF jump target {then_end} at {offset}")
                    # An unconditional jump ending exactly at then_end is
                    # the ELSE separator; its target ends the else block.
                    # Ignore BREAK jumps targeting loop_exit!
                    else_end = None
                    probe = index
                    while probe < len(instrs) and instrs[probe][3] < then_end:
                        probe += 1
                    if (probe < len(instrs) and instrs[probe][3] == then_end
                            and instrs[probe][1] == 0x02):
                        target = instrs[probe][3] + instrs[probe][2][0]
                        if target > then_end and target != loop_exit and target <= end_offset:
                            else_end = target
                            then_content_end = instrs[probe][0]
                        else:
                            then_content_end = then_end
                    else:
                        then_content_end = then_end
                    if else_end is not None and else_end > end_offset:
                        raise DecompileError(f"ELSE jump target {else_end} at {offset}")
                    lines.append(f"{indent}IF {condition} THEN")
                    body, index = self.parse_block(
                        instrs, index, then_content_end, depth + 1, loop_exit=loop_exit)
                    lines.extend(body)
                    if else_end is not None:
                        index += 1      # skip the ELSE jump itself
                        lines.append(f"{indent}ELSE")
                        body, index = self.parse_block(
                            instrs, index, else_end, depth + 1, loop_exit=loop_exit)
                        lines.extend(body)
                    lines.append(f"{indent}ENDIF")
                    break
                else:
                    raise DecompileError(
                        f"opcode {op:#04x} not valid in statement at {offset}")
        return lines, index


def decompile_script(compiled: bytes, var_names=None, functions=None,
                     window_names=None) -> str:
    """Compiled script blob -> source text.  Raises DecompileError."""
    decl_lines = []
    if (len(compiled) >= 13 and compiled[:8] == b"\x00" * 8
            and compiled[-5:] == b"\x01\x00\x00\x00\x00"):
        # CEventDispatch event script form.
        header, trailing = 8, 4
    elif len(compiled) >= 13 and compiled[:8] == b"\x00" * 8 and compiled[-1] == 0x01:
        local_cnt = struct.unpack_from("<I", compiled, 8)[0]
        if local_cnt == 0:
            header, trailing = 12, 0
        elif 0 < local_cnt < 1024 and 12 + 8 * local_cnt < len(compiled):
            for i in range(local_cnt):
                ltype, ldim = struct.unpack_from("<2I", compiled, 12 + i * 8)
                tname = _LOCAL_TYPES.get(ltype)
                if tname is None:
                    raise DecompileError(f"unknown local type {ltype} at index {i}")
                if ltype in (6, 7, 8) or ldim > 0:
                    decl_lines.append(f"DIM _L{i}({ldim}) AS {tname}")
                else:
                    decl_lines.append(f"DIM _L{i} AS {tname}")
            header, trailing = 12 + 8 * local_cnt, 0
        else:
            raise DecompileError(f"bad local_cnt {local_cnt} in script header")
    else:
        raise DecompileError(f"bad script header {compiled[:12].hex()}")
    decompiler = _Decompiler(var_names, functions, window_names)
    instrs = decompiler.tokenize(compiled, header, trailing)
    end_offset = instrs[-1][0]
    lines, index = decompiler.parse_block(instrs, 0, end_offset, 0)
    if index != len(instrs) - 1:
        raise DecompileError("script parse did not reach end token")
    return "\n".join(decl_lines + lines)


def decompile_expression(compiled: bytes, var_names=None, functions=None,
                         window_names=None) -> str:
    """Compiled expression blob -> source text.  Raises DecompileError."""
    if not compiled:
        return ""
    if len(compiled) < 20:
        raise DecompileError(f"expression too short {len(compiled)}")
    header = struct.unpack_from("<5I", compiled, 0)
    if header[1:] != (0, 1, header[0], 0) or header[0] not in (3, 4):
        raise DecompileError(f"bad expression header {header}")
    decompiler = _Decompiler(var_names, functions, window_names)
    instrs = decompiler.tokenize(compiled, 20)
    # Reuse the statement parser by treating the return as a pop: parse
    # the token stream as one expression statement ending at 0x2c/0x2d.
    stack, pending = [], []
    for offset, op, operands, _nxt in instrs:
        if op in (0x25, 0x26, 0x27, 0x0A):
            stack.append(("atom", decompiler.var_name(operands[0])))
        elif op == 0x11:
            stack.append(("atom", str(operands[0])))
        elif op == 0x12:
            stack.append(("atom", repr(operands[0])))
        elif op == 0x13:
            stack.append(("str", operands[0]))
        elif op in (0x47, 0x4A):
            if not stack:
                raise DecompileError(f"conversion on empty stack at {offset}")
        elif op in _BINARY_OPS:
            if len(stack) < 2:
                raise DecompileError(f"binary op on short stack at {offset}")
            right, left = stack.pop(), stack.pop()
            stack.append(("bin", _BINARY_OPS[op], left, right))
        elif op == 0x76:
            if not stack:
                raise DecompileError(f"NOT on empty stack at {offset}")
            stack.append(("not", stack.pop()))
        elif op in (0x74, 0x75):
            if not stack:
                raise DecompileError(f"logical jump on empty stack at {offset}")
            pending.append("OR" if op == 0x74 else "AND")
        elif op == 0x48:
            if not pending or len(stack) < 2:
                raise DecompileError(f"logical combine mismatch at {offset}")
            right, left = stack.pop(), stack.pop()
            stack.append(("bin", pending.pop(), left, right))
        elif op == 0x07:
            stack.append(decompiler.function_call(operands, stack))
        elif op == 0x0B:
            stack.append(decompiler.object_ref(operands))
        elif op in (0x2C, 0x2D):
            if len(stack) != 1 or pending:
                raise DecompileError("expression stack depth at return")
            return _render(stack.pop())
        else:
            raise DecompileError(
                f"opcode {op:#04x} not valid in expression at {offset}")
    raise DecompileError("expression ends without return")


def parse_runtime(data: bytes, var_names=None, functions=None,
                  window_names=None):
    if len(data) < 9:
        raise ValueError("MCGS_STGY too short")
    header = data[:5]
    cursor = Cursor(data, 5)
    strategies = []

    for _ in range(cursor.u32()):
        rows = []
        for _ in range(cursor.u32()):
            cells = []
            for _ in range(cursor.u32()):
                conditions = []
                for _ in range(cursor.u32()):
                    class_id, subtype = cursor.u16(), cursor.u16()
                    if (class_id, subtype) != (4, 2):
                        raise ValueError(f"Unknown condition class {class_id}/{subtype}")
                    state = cursor.u32()
                    compiled = cursor.take(cursor.u32())
                    expression = "\x010" if not compiled else "1\x010"
                    expr_error = None
                    if compiled and var_names:
                        try:
                            expression = decompile_expression(
                                compiled, var_names, functions,
                                window_names) + "\x010"
                        except DecompileError as exc:
                            expr_error = str(exc)
                    conditions.append(Node("CStgyConnIF", {
                        "state_word": state,
                        "label": "",
                        "compiled": compiled,
                        "expression": expression,
                        "_decompile_error": expr_error,
                    }))
                actions = []
                for _ in range(cursor.u32()):
                    class_id, subtype = cursor.u16(), cursor.u16()
                    if (class_id, subtype) != (14, 1):
                        raise ValueError(f"Unknown action class {class_id}/{subtype}")
                    compiled = cursor.take(cursor.u32())
                    try:
                        source = decompile_script(
                            compiled, var_names, functions, window_names)
                        source_error = None
                    except DecompileError as exc:
                        # Keep bytecode, emit empty source (old behaviour).
                        source, source_error = "", str(exc)
                    actions.append(Node("CStgyFuncProg", {
                        # Label/state are editor-only in this sample.
                        "state_word": 0,
                        "label": "脚本程序",
                        "compiled": compiled,
                        "source": source,
                        "_decompile_error": source_error,
                    }))
                cells.append(Node("CStrategyCell", {
                    "conditions": conditions,
                    "actions": actions,
                }))
            rows.append(Node("CStrategyRow", {"cells": cells}))
        name = cursor.text()
        strategy_id = cursor.u32()
        flag = cursor.u32()
        strategies.append(Node("CStrategyBlock", {
            "rows": rows,
            "name": name,
            "comment": "",
            "tail_words": [0, 2, strategy_id, flag, 0],
        }))

    triggers = []
    for _ in range(cursor.u32()):
        class_id, subtype = cursor.u16(), cursor.u16()
        if subtype != 3 or class_id not in TRIGGER_CLASSES:
            raise ValueError(f"Unknown trigger class {class_id}/{subtype}")
        trigger_id, strategy_id, trigger_type, common = (
            cursor.u32(), cursor.u32(), cursor.u32(), cursor.u32()
        )
        fields: dict[str, Any] = {
            "trigger_id": trigger_id,
            "strategy_id": strategy_id,
            "trigger_type": trigger_type,
            "note": DEFAULT_NOTES.get(trigger_type, ""),
            "common_tail": [common, 0, 0],
        }
        class_name = TRIGGER_CLASSES[class_id]
        if class_name == "CTriggerLoop":
            loop_tail = [cursor.u32() for _ in range(8)]
            # Verified sample mapping: editor high word is runtime high word - 1.
            loop_tail[0] = (loop_tail[0] - 0x10000) & 0xFFFFFFFF
            fields["loop_tail"] = loop_tail
        elif class_name == "CTriggerEvent":
            fields["event_cache"] = cursor.take(cursor.u32())
            fields["event_expression"] = cursor.text()
            fields["event_words"] = [cursor.u32(), cursor.u32()]
        elif class_name == "CTriggerKey":
            fields["key_words"] = [cursor.u32(), cursor.u32()]
        elif class_name == "CTriggerAlarm":
            fields["alarm_head"] = [cursor.u32(), cursor.u32()]
            fields["alarm_expr"] = cursor.text()
            fields["alarm_tail"] = [cursor.u32(), cursor.u32()]
        elif class_name == "CTriggerInterrupt":
            fields["interrupt_id"] = cursor.u32()
        triggers.append(Node(class_name, fields))

    if cursor.pos != len(data):
        raise ValueError(f"Parsed to {cursor.pos}, expected EOF {len(data)}")

    # Strategy comments equal their trigger notes in the sample. The system
    # background loop has a distinct default note.
    by_strategy = {t.fields["strategy_id"]: t for t in triggers}
    for strategy in strategies:
        trigger = by_strategy.get(strategy.fields["tail_words"][2])
        if trigger is None:
            continue
        if strategy.fields["name"] == "后台任务" and trigger.fields["trigger_type"] == 2:
            trigger.fields["note"] = "后台按时循环执行"
        strategy.fields["comment"] = trigger.fields["note"]
        if trigger.class_name == "CTriggerEvent":
            expression = trigger.fields["event_expression"] + "\x010"
            for row in strategy.fields["rows"]:
                for cell in row.fields["cells"]:
                    for condition in cell.fields["conditions"]:
                        if condition.fields["compiled"] == trigger.fields["event_cache"]:
                            condition.fields["expression"] = expression
                            condition.fields["state_word"] = 1
    return header, strategies, triggers


def serialize_array(nodes: list[Node]) -> bytes:
    writer = Writer()
    writer.array(nodes)
    return bytes(writer.data)


def serialize_stgy_and_trigger(strategies: list[Node], triggers: list[Node]) -> bytes:
    writer = Writer()
    writer.array(strategies)
    writer.array(triggers)
    return struct.pack("<II", 0x3F800000, len(writer.data)) + bytes(writer.data)


def serialize_trigger_payload(trigger: Node) -> bytes:
    writer = Writer()
    write_fields(writer, trigger)
    return bytes(writer.data)


def convert(runtime: bytes, function_index: bytes | None = None,
            var_names=None, window_names=None) -> dict[str, bytes]:
    functions = parse_function_index(function_index) if function_index else None
    _, strategies, triggers = parse_runtime(
        runtime, var_names=var_names, functions=functions,
        window_names=window_names)
    decompiled = []
    for strategy in strategies:
        for row in strategy.fields["rows"]:
            for cell in row.fields["cells"]:
                for action in cell.fields["actions"]:
                    decompiled.append({
                        "strategy": strategy.fields["name"],
                        "source_chars": len(action.fields["source"]),
                        "error": action.fields.get("_decompile_error"),
                    })
    outputs = {
        "Stgy_lbObjects.bin": serialize_array(strategies),
        "System_StgyAndTrigger.bin": serialize_stgy_and_trigger(strategies, triggers),
    }
    for index, trigger in enumerate(triggers):
        outputs[f"Trigger_{index:03d}_lbContext.bin"] = serialize_trigger_payload(trigger)
    manifest = {
        "strategies": len(strategies),
        "triggers": len(triggers),
        "script_functions": functions or [],
        "function_table": "index" if functions else "embedded-default",
        "decompiled_actions": decompiled,
        "editor_only_defaults": [
            "action label='脚本程序' (custom labels are editor-only)",
            "action state_word=0",
            "source comments/blank lines/spacing are not in bytecode",
            "strategy tail_words[0]=0, tail_words[1]=2",
            "trigger/strategy notes reconstructed from trigger type",
        ],
        "sha256": {name: hashlib.sha256(data).hexdigest() for name, data in outputs.items()},
    }
    outputs["manifest.json"] = json.dumps(manifest, ensure_ascii=False, indent=2).encode()
    return outputs


def compare(outputs: dict[str, bytes], blob_dir: Path) -> list[dict[str, Any]]:
    expected = {
        "Stgy_lbObjects.bin": blob_dir / "Stgy/000_lbObjects.bin",
        "System_StgyAndTrigger.bin": blob_dir / "System/016_lbContext.bin",
    }
    for name in outputs:
        if name.startswith("Trigger_"):
            index = int(name.split("_")[1])
            expected[name] = blob_dir / f"Trigger/{index:03d}_lbContext.bin"
    report = []
    for name, path in expected.items():
        actual, wanted = outputs[name], path.read_bytes()
        first_diff = next(
            (i for i, pair in enumerate(zip(actual, wanted)) if pair[0] != pair[1]),
            None,
        )
        if first_diff is None and len(actual) != len(wanted):
            first_diff = min(len(actual), len(wanted))
        report.append({
            "file": name,
            "actual_size": len(actual),
            "expected_size": len(wanted),
            "byte_identical": actual == wanted,
            "first_diff": first_diff,
        })
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("runtime", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--function-index", type=Path)
    parser.add_argument("--datacentre", type=Path,
                        help="MCGS_DATACENTRE.bin for variable names")
    parser.add_argument("--objects-dir", type=Path,
                        help="runtime objects dir: DATACENTRE, "
                             "Script_FunctionIndex and window names "
                             "are picked up from it")
    parser.add_argument("--check-blobs", type=Path,
                        help="mcp-blobs/blobs directory containing Stgy/System/Trigger")
    args = parser.parse_args()

    function_index = args.function_index
    datacentre = args.datacentre
    window_names = None
    if args.objects_dir:
        window_names = load_window_names(args.objects_dir)
        if function_index is None:
            hits = [p for p in sorted(args.objects_dir.glob(
                "*Script_FunctionIndex.bin")) if ".raw." not in p.name]
            function_index = hits[0] if hits else None
        if datacentre is None:
            hits = [p for p in sorted(args.objects_dir.glob(
                "*MCGS_DATACENTRE.bin")) if ".raw." not in p.name]
            datacentre = hits[0] if hits else None
    var_names = (load_var_names(datacentre.read_bytes())
                 if datacentre else None)
    outputs = convert(
        args.runtime.read_bytes(),
        function_index.read_bytes() if function_index else None,
        var_names=var_names,
        window_names=window_names,
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, data in outputs.items():
        (args.output_dir / name).write_bytes(data)
    print(f"Wrote {len(outputs)} files to {args.output_dir}")
    if args.check_blobs:
        for row in compare(outputs, args.check_blobs):
            print(
                f"{row['file']}: {row['actual_size']} vs {row['expected_size']} bytes, "
                f"identical={row['byte_identical']}, first_diff={row['first_diff']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
