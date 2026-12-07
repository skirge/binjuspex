"""Render headers and describe a Binjuspex export without Binary Ninja dependencies."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Protocol


MANIFEST_SCHEMA_VERSION = 2


class TextToken(Protocol):
    text: str


class ExportedFunction(Protocol):
    start: int
    name: str
    pseudocode: Path
    header: Path | None


def render_function_header(tokens: Iterable[TextToken]) -> str:
    """Render a standalone declaration header from Binary Ninja type tokens."""
    prototype = "".join(token.text for token in tokens).strip()
    if not prototype.endswith(";"):
        prototype += ";"
    return f'#pragma once\n\n#include "all_types.h"\n\n{prototype}\n'


class ExportManifest:
    """Collect and persist the machine-readable result of one export run."""

    def __init__(
        self,
        output_directory: Path,
        binary: dict[str, object],
        generator_version: str,
    ) -> None:
        self.output_directory = output_directory
        self.binary = binary
        self.generator_version = generator_version
        self.functions: list[dict[str, object]] = []
        self.errors: list[dict[str, object]] = []
        self.all_types: dict[str, object] | None = None
        self.string_xrefs: dict[str, object] | None = None

    def set_all_types(self, path: Path, count: int) -> None:
        self.all_types = {
            "path": self._relative_path(path),
            "count": count,
        }

    def set_string_xrefs(
        self,
        path: Path,
        string_count: int,
        xref_count: int,
    ) -> None:
        self.string_xrefs = {
            "path": self._relative_path(path),
            "string_count": string_count,
            "xref_count": xref_count,
        }

    def add_function(self, dumped: ExportedFunction) -> None:
        self.functions.append({
            "address": dumped.start,
            "address_hex": f"0x{dumped.start:X}",
            "name": dumped.name,
            "pseudocode": self._relative_path(dumped.pseudocode),
            "header": (
                self._relative_path(dumped.header)
                if dumped.header is not None
                else None
            ),
        })

    def add_error(
        self,
        error: Exception,
        *,
        address: int | None = None,
        name: str | None = None,
    ) -> None:
        self.errors.append({
            "address": address,
            "address_hex": f"0x{address:X}" if address is not None else None,
            "name": name,
            "type": type(error).__name__,
            "message": str(error),
        })

    def write(self, status: str) -> Path:
        destination = self.output_directory / "manifest.json"
        payload = {
            "schema_version": MANIFEST_SCHEMA_VERSION,
            "generator": {
                "name": "binjuspex",
                "version": self.generator_version,
            },
            "status": status,
            "binary": self.binary,
            "artifacts": {
                "all_types": self.all_types,
                "string_xrefs": self.string_xrefs,
            },
            "functions": self.functions,
            "errors": self.errors,
        }
        destination.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        return destination

    def _relative_path(self, path: Path) -> str:
        return path.relative_to(self.output_directory).as_posix()
