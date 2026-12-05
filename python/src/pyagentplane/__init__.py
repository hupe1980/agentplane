"""Run and strictly replay a declarative agent in the embedded Rust runtime."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from importlib.metadata import version
from pathlib import Path
from typing import Literal, TypeAlias, TypedDict

from . import _native
from ._json import (
    MAX_BYTES,
    AgentPlaneError,
    InputError,
    JsonInput,
    JsonValue,
    _Element,
    encode_input,
)

__version__ = version("pyagentplane")
__all__ = [
    "Agent",
    "AgentPlaneError",
    "ExecutionError",
    "InputError",
    "JsonValue",
    "ManifestError",
    "OutputLabel",
    "ReplayResult",
    "RunResult",
    "RunStatus",
    "StoreError",
    "SubjectRef",
    "__version__",
]


class ManifestError(AgentPlaneError, ValueError):
    """The supplied declaration is invalid."""


class ExecutionError(AgentPlaneError, RuntimeError):
    """The runtime could not build or execute the requested operation."""


class StoreError(ExecutionError):
    """The journal or requested run could not be opened or read."""


@contextmanager
def _native_errors() -> Iterator[None]:
    try:
        yield
    except _native.InputError as error:
        raise InputError(str(error)) from error
    except _native.ManifestError as error:
        raise ManifestError(str(error)) from error
    except _native.StoreError as error:
        raise StoreError(str(error)) from error
    except _native.ExecutionError as error:
        raise ExecutionError(str(error)) from error


class SubjectRef(TypedDict):
    """Location of a data-subject binding in the journal."""

    run: str
    index: int


class _Label(TypedDict):
    provenance: list[str]
    trust: Literal["trusted", "untrusted"]
    sensitivity: Literal["public", "internal", "confidential", "secret"]


class OutputLabel(_Label, total=False):
    """The Rust runtime's information-flow label on the returned value."""

    data_subjects: list[SubjectRef]


RunStatus: TypeAlias = Literal[
    "succeeded",
    "failed",
    "suspended",
    "exhausted",
    "quarantined",
    "replanning",
    "cancelled",
    "abandoned",
    "swept",
    "broke-glass",
    "halt-lifted",
    "hold-released",
    "assessed",
    "withheld",
    "observed",
]


@dataclass(frozen=True, slots=True)
class RunResult:
    """Recorded outcome. Inspect status before using output."""

    run_id: str
    status: RunStatus
    output: JsonValue
    output_label: OutputLabel | None
    chain_head: str
    reason: str | None


@dataclass(frozen=True, slots=True)
class ReplayResult:
    """Strict comparison of a journaled run with this declaration."""

    run_id: str
    verdict: Literal["verified", "diverged", "cannot_replay"]
    diagnostics: str
    recorded_digest: str | None
    candidate_digest: str | None


@dataclass(frozen=True, slots=True, init=False)
class Agent:
    """A validated declaration. Each run opens its own runtime and journal."""

    name: str
    digest: str
    capabilities: tuple[str, ...]
    _source: str = field(repr=False)

    def __init__(self, source: str) -> None:
        if type(source) is not str:
            raise ManifestError(
                "Expected YAML text. Use Agent.from_file() to open a path"
            )
        try:
            if len(source) > MAX_BYTES or len(source.encode("utf-8")) > MAX_BYTES:
                raise ManifestError("Manifest exceeds 1 MiB")
        except UnicodeEncodeError as error:
            raise ManifestError("Manifest must be valid UTF-8") from error
        with _native_errors():
            metadata = json.loads(_native.validate_manifest(source))
        object.__setattr__(self, "_source", source)
        object.__setattr__(self, "name", metadata["name"])
        object.__setattr__(self, "digest", metadata["digest"])
        object.__setattr__(self, "capabilities", tuple(metadata["capabilities"]))

    @classmethod
    def from_yaml(cls, source: str) -> Agent:
        """Validate one YAML declaration and compute its canonical digest."""
        return cls(source)

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> Agent:
        """Read a UTF-8 declaration. File access errors propagate as OSError."""
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ManifestError("Manifest exceeds 1 MiB")
        try:
            return cls(raw.decode("utf-8"))
        except UnicodeDecodeError as error:
            raise ManifestError("Manifest must be valid UTF-8") from error

    def run(
        self,
        input: JsonInput[_Element],
        *,
        store: str | os.PathLike[str] | None = None,
        capability: str | None = None,
        allow_live_providers: bool = False,
    ) -> RunResult:
        """Start a run. Supply a redb path to retain its journal for replay."""
        encoded = encode_input(input)
        path = None if store is None else os.fspath(store)
        with _native_errors():
            result = _native.run_manifest(
                self._source, encoded, path, capability, allow_live_providers
            )
        return RunResult(**json.loads(result))

    async def arun(
        self,
        input: JsonInput[_Element],
        *,
        store: str | os.PathLike[str] | None = None,
        capability: str | None = None,
        allow_live_providers: bool = False,
    ) -> RunResult:
        """Run off the event loop. Cancelling a waiter can leave its run executing."""
        return await asyncio.to_thread(
            self.run,
            input,
            store=store,
            capability=capability,
            allow_live_providers=allow_live_providers,
        )

    def replay(self, run_id: str, *, store: str | os.PathLike[str]) -> ReplayResult:
        """Verify a recorded run offline against this exact declaration."""
        with _native_errors():
            result = _native.replay_manifest(self._source, run_id, os.fspath(store))
        return ReplayResult(**json.loads(result))

    async def areplay(
        self, run_id: str, *, store: str | os.PathLike[str]
    ) -> ReplayResult:
        """Perform strict replay off the event loop."""
        return await asyncio.to_thread(self.replay, run_id, store=store)
