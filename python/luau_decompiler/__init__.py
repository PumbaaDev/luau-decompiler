"""Offline Luau bytecode decompiler, disassembler and control-flow graph export.

Every function takes compiled Luau bytecode as ``bytes``, ``bytearray`` or
``memoryview`` and returns a ``str``. The GIL is released while the native code
runs. Input is treated as hostile: it is decoded under the core's hardened size,
output and work limits.

Errors:
    TypeError: the input is not a bytes-like object of a supported type.
    ValueError: the input or the output is over a limit, the input cannot be
        decoded, or an option value is not recognised.
    RuntimeError: the native code failed internally.
"""

from typing import Optional, Union

from ._native import __version__
from ._native import cfg_dot as _cfg_dot
from ._native import cfg_json as _cfg_json
from ._native import cfg_mermaid as _cfg_mermaid
from ._native import decompile as _decompile
from ._native import disassemble as _disassemble

__all__ = [
    "__version__",
    "cfg_dot",
    "cfg_json",
    "cfg_mermaid",
    "decompile",
    "disassemble",
]

_BytesLike = Union[bytes, bytearray, memoryview]


def decompile(
    bytes: _BytesLike,
    *,
    types: bool = False,
    types_env: str = "auto",
    string_interp: Optional[str] = None,
    naming: str = "default",
) -> str:
    """Decompile Luau bytecode into Luau source.

    Args:
        bytes: Compiled Luau bytecode.
        types: Ask for type annotations in the output.
        types_env: Type environment: ``"auto"``, ``"roblox"`` or ``"generic"``.
        string_interp: String interpolation mode, or ``None`` for the default.
        naming: Local naming scheme: ``"default"`` or ``"oracle"``.
    """
    return _decompile(
        bytes,
        types=types,
        types_env=types_env,
        string_interp=string_interp,
        naming=naming,
    )


def disassemble(bytes: _BytesLike, show_debug: bool = False) -> str:
    """Disassemble Luau bytecode into a readable listing.

    Args:
        bytes: Compiled Luau bytecode.
        show_debug: Include debug information in the listing.
    """
    return _disassemble(bytes, show_debug)


def cfg_json(bytes: _BytesLike, proto: int = 0, max_blocks: int = 1500) -> str:
    """Return the control-flow graph of one function as a JSON document.

    Args:
        bytes: Compiled Luau bytecode.
        proto: Index of the function prototype.
        max_blocks: Upper limit on the number of basic blocks.
    """
    return _cfg_json(bytes, proto, max_blocks)


def cfg_dot(bytes: _BytesLike, proto: int = 0, max_blocks: int = 1500) -> str:
    """Return the control-flow graph of one function in Graphviz DOT format.

    Args:
        bytes: Compiled Luau bytecode.
        proto: Index of the function prototype.
        max_blocks: Upper limit on the number of basic blocks.
    """
    return _cfg_dot(bytes, proto, max_blocks)


def cfg_mermaid(bytes: _BytesLike, proto: int = 0, max_blocks: int = 1500) -> str:
    """Return the control-flow graph of one function as a Mermaid flowchart.

    Args:
        bytes: Compiled Luau bytecode.
        proto: Index of the function prototype.
        max_blocks: Upper limit on the number of basic blocks.
    """
    return _cfg_mermaid(bytes, proto, max_blocks)
