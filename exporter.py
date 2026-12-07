"""Pure-Python helpers for exporting Binary Ninja pseudocode."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol


MAX_FILENAME_COMPONENT_BYTES = 120
_RESERVED_FILENAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


class ExportableFunction(Protocol):
    """The subset of Binary Ninja's Function API used by the exporter."""

    start: int


class ExportCancelled(Exception):
    """Raised when an export is cancelled at a safe checkpoint."""


@dataclass(frozen=True)
class DumpedFunction:
    """A successfully exported function."""

    start: int
    name: str
    pseudocode: Path
    header: Path | None = None


def sanitize_filename_component(value: str) -> str:
    """Return a portable, bounded filename component derived from untrusted input."""
    sanitized = _RESERVED_FILENAME_CHARS_RE.sub("_", value).strip(" .")
    if sanitized in {"", ".", ".."}:
        sanitized = "no_name"

    encoded = sanitized.encode("utf-8")
    if len(encoded) <= MAX_FILENAME_COMPONENT_BYTES:
        return sanitized

    digest = hashlib.sha256(encoded).hexdigest()[:12]
    byte_budget = MAX_FILENAME_COMPONENT_BYTES - len(digest) - 1
    prefix = encoded[:byte_budget].decode("utf-8", errors="ignore").rstrip(" .")
    return f"{prefix or 'no_name'}-{digest}"


def function_filename(name: str, start: int, suffix: str = "c") -> str:
    """Build a stable filename that remains unique when function names collide."""
    safe_name = sanitize_filename_component(name)
    safe_suffix = suffix.removeprefix(".")
    return f"{safe_name}@{start:X}.{safe_suffix}"


class FunctionExporter:
    """Render functions once and cache successful exports by start address."""

    def __init__(
        self,
        output_directory: Path,
        render: Callable[[ExportableFunction], str],
        get_name: Callable[[ExportableFunction], str],
        is_cancelled: Callable[[], bool] = lambda: False,
        render_header: Callable[[ExportableFunction], str] | None = None,
    ) -> None:
        self.output_directory = output_directory
        self._render = render
        self._render_header = render_header
        self._get_name = get_name
        self._is_cancelled = is_cancelled
        self._cache: dict[int, DumpedFunction] = {}

    def export(self, function: ExportableFunction) -> DumpedFunction:
        """Export ``function`` unless its address was exported successfully before."""
        cached = self._cache.get(function.start)
        if cached is not None:
            return cached
        if self._is_cancelled():
            raise ExportCancelled

        name = self._get_name(function)
        destination = self.output_directory / function_filename(name, function.start)
        pseudocode = self._render(function)
        header = (
            self._render_header(function)
            if self._render_header is not None
            else None
        )
        if self._is_cancelled():
            raise ExportCancelled
        destination.write_text(pseudocode, encoding="utf-8", newline="\n")
        header_destination = None
        if header is not None:
            header_destination = destination.with_suffix(".h")
            header_destination.write_text(
                header, encoding="utf-8", newline="\n")

        dumped = DumpedFunction(
            function.start, name, destination, header_destination)
        self._cache[function.start] = dumped
        return dumped

    def __len__(self) -> int:
        return len(self._cache)
