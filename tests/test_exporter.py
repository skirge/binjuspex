import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from exporter import (
    MAX_FILENAME_COMPONENT_BYTES,
    ExportCancelled,
    FunctionExporter,
    function_filename,
    sanitize_filename_component,
)


class FakeFunction:
    def __init__(self, start: int) -> None:
        self.start = start


def test_function_filename_is_portable_and_address_qualified() -> None:
    filename = function_filename('../bad:name\\value?.', 0x401000)

    assert filename == '_bad_name_value_@401000.c'
    assert '/' not in filename
    assert '\\' not in filename


def test_long_filename_component_is_bounded_and_stable() -> None:
    value = 'ż' * 200

    first = sanitize_filename_component(value)
    second = sanitize_filename_component(value)

    assert first == second
    assert len(first.encode('utf-8')) <= MAX_FILENAME_COMPONENT_BYTES


def test_same_name_at_different_addresses_does_not_collide(tmp_path: Path) -> None:
    exporter = FunctionExporter(
        tmp_path,
        lambda _: 'code',
        lambda _: 'same/name',
        render_header=lambda _: 'header',
    )

    first = exporter.export(FakeFunction(0x1000))
    second = exporter.export(FakeFunction(0x2000))

    assert first.pseudocode != second.pseudocode
    assert first.pseudocode.read_text(encoding='utf-8') == 'code'
    assert first.header.read_text(encoding='utf-8') == 'header'
    assert second.pseudocode.read_text(encoding='utf-8') == 'code'


def test_export_is_cached_only_after_success(tmp_path: Path) -> None:
    calls = 0

    def render(_: FakeFunction) -> str:
        nonlocal calls
        calls += 1
        return 'code'

    exporter = FunctionExporter(
        tmp_path, render, lambda _: 'function', render_header=lambda _: 'header')
    function = FakeFunction(0x1000)

    first = exporter.export(function)
    second = exporter.export(function)

    assert first is second
    assert calls == 1
    assert len(exporter) == 1


def test_failed_export_is_not_cached(tmp_path: Path) -> None:
    calls = 0

    def render(_: FakeFunction) -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError('render failed')
        return 'code'

    exporter = FunctionExporter(
        tmp_path, render, lambda _: 'function', render_header=lambda _: 'header')
    function = FakeFunction(0x1000)

    try:
        exporter.export(function)
    except RuntimeError:
        pass

    dumped = exporter.export(function)

    assert calls == 2
    assert dumped.pseudocode.exists()


def test_failed_header_export_is_not_cached(tmp_path: Path) -> None:
    calls = 0

    def render_header(_: FakeFunction) -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError('header render failed')
        return 'header'

    exporter = FunctionExporter(
        tmp_path,
        lambda _: 'code',
        lambda _: 'function',
        render_header=render_header,
    )
    function = FakeFunction(0x1000)

    try:
        exporter.export(function)
    except RuntimeError:
        pass

    dumped = exporter.export(function)

    assert calls == 2
    assert dumped.header.exists()
    assert len(exporter) == 1


def test_cancellation_after_render_does_not_write_or_cache(tmp_path: Path) -> None:
    cancelled = False

    def render(_: FakeFunction) -> str:
        nonlocal cancelled
        cancelled = True
        return 'code'

    exporter = FunctionExporter(
        tmp_path,
        render,
        lambda _: 'function',
        lambda: cancelled,
        render_header=lambda _: 'header',
    )

    try:
        exporter.export(FakeFunction(0x1000))
    except ExportCancelled:
        pass

    assert list(tmp_path.iterdir()) == []
    assert len(exporter) == 0
