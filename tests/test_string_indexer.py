import json
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from exporter import ExportCancelled

# string_indexer uses a relative import when loaded as part of the plugin. Give
# it that package context without importing Binary Ninja from __init__.py.
import importlib.util


package_name = 'binjuspex_test_package'
package = type(sys)(package_name)
package.__path__ = [str(Path(__file__).resolve().parents[1])]
sys.modules[package_name] = package
sys.modules[f'{package_name}.exporter'] = sys.modules['exporter']
spec = importlib.util.spec_from_file_location(
    f'{package_name}.string_indexer',
    Path(__file__).resolve().parents[1] / 'string_indexer.py',
)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
StringIndexer = module.StringIndexer


@dataclass(frozen=True)
class FakeType:
    name: str


@dataclass(frozen=True)
class FakeString:
    start: int
    length: int
    type: FakeType
    value: str


@dataclass(frozen=True)
class FakeArchitecture:
    name: str


@dataclass(frozen=True)
class FakeFunction:
    start: int
    name: str


@dataclass(frozen=True)
class FakeReference:
    address: int
    arch: FakeArchitecture | None
    function: FakeFunction | None


class FakeView:
    def __init__(self) -> None:
        self.string_calls = 0
        self.reference_calls = []

    def get_strings(self):
        self.string_calls += 1
        return [
            FakeString(0x5000, 5, FakeType('AsciiString'), 'later'),
            FakeString(0x4000, 4, FakeType('Utf8String'), 'żółć'),
        ]

    def get_code_refs(self, address):
        self.reference_calls.append(address)
        if address == 0x4000:
            return [
                FakeReference(
                    0x4020,
                    FakeArchitecture('x86_64'),
                    FakeFunction(0x4010, 'parse_request'),
                ),
                FakeReference(0x4010, None, None),
            ]
        return []


def test_index_is_sorted_complete_and_cached(tmp_path: Path) -> None:
    view = FakeView()
    progress = []
    indexer = StringIndexer(view, progress=lambda current, total: progress.append(
        (current, total)))

    first = indexer.export(tmp_path / 'string_xrefs.json')
    second = indexer.index()
    payload = json.loads(
        (tmp_path / 'string_xrefs.json').read_text(encoding='utf-8'))

    assert first is second
    assert view.string_calls == 1
    assert view.reference_calls == [0x4000, 0x5000]
    assert progress == [(1, 2), (2, 2)]
    assert payload['schema_version'] == 1
    assert payload['string_count'] == 2
    assert payload['xref_count'] == 2
    assert [entry['address'] for entry in payload['strings']] == [0x4000, 0x5000]
    assert payload['strings'][0]['value'] == 'żółć'
    assert payload['strings'][0]['xrefs'][0]['address'] == 0x4010
    assert payload['strings'][0]['xrefs'][1]['function_name'] == 'parse_request'


def test_cancellation_does_not_write_partial_index(tmp_path: Path) -> None:
    indexer = StringIndexer(FakeView(), is_cancelled=lambda: True)

    try:
        indexer.export(tmp_path / 'string_xrefs.json')
    except ExportCancelled:
        pass

    assert not (tmp_path / 'string_xrefs.json').exists()
