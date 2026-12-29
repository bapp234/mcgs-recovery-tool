#!/usr/bin/env python3
"""Shared MCGS script/expression decompiler for the window parts.

The implementation lives in ../mcgs-strategy-convert.py (kept standalone
so that converter works on its own); this module loads it and re-exports
the decompiler API:

    decompile_script(compiled, var_names, functions, window_names) -> str
    decompile_expression(compiled, var_names, functions, window_names) -> str
    load_var_names(datacentre_bytes) -> list[str]
    load_window_names(objects_dir) -> dict[int, str]
    DecompileError

``functions`` is the parsed Script_FunctionIndex list (or None for the
embedded default table).  Both decompilers raise DecompileError on
unknown opcodes/ids; callers should keep the compiled bytecode and emit
empty source in that case.

Verified on the McgsPro 3.3.6 sample: 9/9 strategy actions, all button
scripts with runtime source, Click event scripts (!ChangePassword(),
!SetCurrentLanguageIndex(n)), 535 shape + 297 label animation
expressions (including $username), condition expressions.
"""
import importlib.util
import sys
from pathlib import Path

_STRATEGY = Path(__file__).resolve().parent.parent / "mcgs-strategy-convert.py"
_spec = importlib.util.spec_from_file_location("mcgs_strategy_convert", _STRATEGY)
_module = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("mcgs_strategy_convert", _module)
_spec.loader.exec_module(_module)

DecompileError = _module.DecompileError
SYSTEM_VARIABLES = _module.SYSTEM_VARIABLES
DEFAULT_FUNCTIONS = _module.DEFAULT_FUNCTIONS
decompile_script = _module.decompile_script
decompile_expression = _module.decompile_expression
load_var_names = _module.load_var_names
load_window_names = _module.load_window_names
parse_function_index = _module.parse_function_index

__all__ = [
    "DecompileError", "SYSTEM_VARIABLES", "DEFAULT_FUNCTIONS",
    "decompile_script", "decompile_expression",
    "load_var_names", "load_window_names", "parse_function_index",
]
