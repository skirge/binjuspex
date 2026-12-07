"""Build a deterministic index of discovered strings and their code references."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Protocol

from .exporter import ExportCancelled


STRING_INDEX_SCHEMA_VERSION = 1


class StringType(Protocol):
    name: str


class StringReference(Protocol):
    start: int
    length: int
    type: StringType
    value: str


class Architecture(Protocol):
    name: str


class ReferencingFunction(Protocol):
    start: int
    name: str


class CodeReference(Protocol):
    address: int
    arch: Architecture | None
    function: ReferencingFunction | None


class StringView(Protocol):
    def get_strings(self) -> Iterable[StringReference]: ...

    def get_code_refs(self, address: int) -> Iterable[CodeReference]: ...


@dataclass(frozen=True)
class StringIndex:
    """The serialized string index and its aggregate counts."""

    strings: tuple[dict[str, object], ...]
    xref_count: int

    @property
    def string_count(self) -> int:
        return len(self.strings)

    def write(self, destination: Path) -> Path:
        payload = {
            "schema_version": STRING_INDEX_SCHEMA_VERSION,
            "string_count": self.string_count,
            "xref_count": self.xref_count,
            "strings": self.strings,
        }
        destination.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        return destination


class StringIndexer:
    """Index Binary Ninja strings using only get_strings() and get_code_refs()."""

    def __init__(
        self,
        view: StringView,
        is_cancelled: Callable[[], bool] = lambda: False,
        progress: Callable[[int, int], None] = lambda _current, _total: None,
    ) -> None:
        self._view = view
        self._is_cancelled = is_cancelled
        self._progress = progress
        self._cache: StringIndex | None = None

    def index(self) -> StringIndex:
        if self._cache is not None:
            return self._cache
        self._check_cancelled()

        strings = sorted(self._view.get_strings(), key=lambda item: item.start)
        entries = []
        xref_count = 0
        total = len(strings)
        for current, string in enumerate(strings, start=1):
            self._check_cancelled()
            references = sorted(
                self._view.get_code_refs(string.start),
                key=self._reference_sort_key,
            )
            xrefs = [self._serialize_reference(reference) for reference in references]
            xref_count += len(xrefs)
            entries.append({
                "address": string.start,
                "address_hex": f"0x{string.start:X}",
                "length": string.length,
                "type": string.type.name,
                "value": string.value,
                "xrefs": xrefs,
            })
            self._progress(current, total)

        self._check_cancelled()
        self._cache = StringIndex(tuple(entries), xref_count)
        return self._cache

    def export(self, destination: Path) -> StringIndex:
        index = self.index()
        self._check_cancelled()
        index.write(destination)
        return index

    def _check_cancelled(self) -> None:
        if self._is_cancelled():
            raise ExportCancelled

    @staticmethod
    def _reference_sort_key(reference: CodeReference) -> tuple[int, int]:
        function_start = (
            reference.function.start if reference.function is not None else -1)
        return reference.address, function_start

    @staticmethod
    def _serialize_reference(reference: CodeReference) -> dict[str, object]:
        function = reference.function
        function_address = function.start if function is not None else None
        return {
            "address": reference.address,
            "address_hex": f"0x{reference.address:X}",
            "architecture": (
                reference.arch.name if reference.arch is not None else None),
            "function_address": function_address,
            "function_address_hex": (
                f"0x{function_address:X}"
                if function_address is not None
                else None
            ),
            "function_name": function.name if function is not None else None,
        }
