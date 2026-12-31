from typing import Optional, Union

__version__: str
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
    types: bool = ...,
    types_env: str = ...,
    string_interp: Optional[str] = ...,
    naming: str = ...,
) -> str: ...
def disassemble(bytes: _BytesLike, show_debug: bool = ...) -> str: ...
def cfg_json(bytes: _BytesLike, proto: int = ..., max_blocks: int = ...) -> str: ...
def cfg_dot(bytes: _BytesLike, proto: int = ..., max_blocks: int = ...) -> str: ...
def cfg_mermaid(bytes: _BytesLike, proto: int = ..., max_blocks: int = ...) -> str: ...
