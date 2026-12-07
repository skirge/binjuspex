"""Helpers for converting Binary Ninja Pseudo C lines to plain source text."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol


class TextToken(Protocol):
    """The subset of InstructionTextToken used by the renderer."""

    text: str
    type: object


class TextLine(Protocol):
    """The subset of DisassemblyTextLine used by the renderer."""

    tags: list[object]
    tokens: list[TextToken]


def _token_type_name(token: TextToken) -> str:
    token_type = token.type
    return getattr(token_type, "name", str(token_type).rsplit(".", 1)[-1])


def render_pseudo_c_lines(lines: Iterable[TextLine]) -> str:
    """Render source lines while excluding UI tag icons and tag-only comments."""
    rendered: list[str] = []

    for line in lines:
        has_tags = bool(line.tags)
        tokens = [
            token for token in line.tokens
            if _token_type_name(token) != "TagToken"
        ]
        text = "".join(token.text for token in tokens)

        # Binary Ninja renders a tag's data as a comment line and associates
        # the originating Tag objects with that line. Keep ordinary comments,
        # including comments on code lines, but omit comments generated solely
        # to display tags in the UI.
        if has_tags and text.lstrip().startswith("//"):
            continue

        rendered.append(text)

    return "\n".join(rendered)
