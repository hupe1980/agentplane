"""Encode Python inputs within the Rust JSON value domain."""

import io
import json
import math
from collections.abc import Mapping, Sequence
from typing import TypeAlias, TypeVar

JsonValue: TypeAlias = (
    bool | int | float | str | list["JsonValue"] | dict[str, "JsonValue"] | None
)

# Bound elements through read-only views so a caller's dict[str, str] or
# list[float] remains a valid argument without an annotation or cast.
_Scalar: TypeAlias = bool | int | float | str | None
_Readable: TypeAlias = _Scalar | Mapping[str, "_Readable"] | Sequence["_Readable"]
_Element = TypeVar("_Element", bound=_Readable)
JsonInput: TypeAlias = _Scalar | dict[str, _Element] | list[_Element]


MAX_BYTES = 1024 * 1024


class AgentPlaneError(Exception):
    """Base exception for the embedded runtime API."""


class InputError(AgentPlaneError, ValueError):
    """The input cannot be represented losslessly as a runtime JSON value."""


def encode_input(value: JsonInput[_Element]) -> str:
    out = io.StringIO()
    remaining = MAX_BYTES
    active: set[int] = set()

    def write(token: str) -> None:
        nonlocal remaining
        try:
            remaining -= len(token.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise InputError(
                "JSON strings must contain valid Unicode scalar values"
            ) from error
        if remaining < 0:
            raise InputError("JSON input exceeds 1 MiB")
        out.write(token)

    def visit(item: object, depth: int) -> None:
        if type(item) in (dict, list):
            if depth >= 64:
                raise InputError("JSON input exceeds 64 levels of nesting")
            if id(item) in active:
                raise InputError("JSON input contains a cycle")
            active.add(id(item))
            if isinstance(item, dict):
                write("{")
                for index, (key, child) in enumerate(item.items()):
                    if type(key) is not str:
                        raise InputError("JSON object keys must be strings")
                    if index:
                        write(",")
                    visit(key, depth + 1)
                    write(":")
                    visit(child, depth + 1)
                write("}")
            elif isinstance(item, list):
                write("[")
                for index, child in enumerate(item):
                    if index:
                        write(",")
                    visit(child, depth + 1)
                write("]")
            active.remove(id(item))
            return

        if item is not None and type(item) not in (str, bool, int, float):
            raise InputError(
                "Expected a JSON value (null, bool, number, string, list or dict)"
            )
        if type(item) is int and not -(2**63) <= item < 2**64:
            raise InputError(
                "JSON integer is outside the runtime's signed/unsigned 64-bit range"
            )
        if type(item) is float and not math.isfinite(item):
            raise InputError("JSON numbers must be finite")
        if isinstance(item, str) and len(item) > remaining:
            raise InputError("JSON input exceeds 1 MiB")
        write(json.dumps(item, ensure_ascii=False, allow_nan=False))

    visit(value, 0)
    return out.getvalue()
