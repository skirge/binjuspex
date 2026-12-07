import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from artifacts import ExportManifest, render_function_header
from exporter import DumpedFunction


class FakeToken:
    def __init__(self, text: str) -> None:
        self.text = text


def test_function_header_includes_types_and_prototype() -> None:
    header = render_function_header([
        FakeToken('int32_t '),
        FakeToken('parse_request'),
        FakeToken('(char* input)'),
    ])

    assert header == (
        '#pragma once\n\n'
        '#include "all_types.h"\n\n'
        'int32_t parse_request(char* input);\n'
    )


def test_function_header_does_not_duplicate_semicolon() -> None:
    header = render_function_header([FakeToken('void run(void);')])

    assert header.endswith('void run(void);\n')
    assert not header.endswith(';;\n')


def test_manifest_records_relative_artifacts_and_errors(tmp_path: Path) -> None:
    pseudocode = tmp_path / 'parse_request@401000.c'
    header = tmp_path / 'parse_request@401000.h'
    manifest = ExportManifest(
        tmp_path,
        {"filename": "server", "architecture": "x86_64"},
        "1.2",
    )
    manifest.set_all_types(tmp_path / 'all_types.h', 7)
    manifest.set_string_xrefs(tmp_path / 'string_xrefs.json', 3, 5)
    manifest.add_function(DumpedFunction(
        0x401000, 'parse_request', pseudocode, header))
    manifest.add_error(RuntimeError('render failed'), address=0x402000, name='run')

    destination = manifest.write('failed')
    payload = json.loads(destination.read_text(encoding='utf-8'))

    assert payload['schema_version'] == 2
    assert payload['status'] == 'failed'
    assert payload['artifacts']['all_types'] == {
        'path': 'all_types.h', 'count': 7}
    assert payload['artifacts']['string_xrefs'] == {
        'path': 'string_xrefs.json', 'string_count': 3, 'xref_count': 5}
    assert payload['functions'][0] == {
        'address': 0x401000,
        'address_hex': '0x401000',
        'name': 'parse_request',
        'pseudocode': 'parse_request@401000.c',
        'header': 'parse_request@401000.h',
    }
    assert payload['errors'][0]['type'] == 'RuntimeError'
    assert payload['errors'][0]['message'] == 'render failed'
