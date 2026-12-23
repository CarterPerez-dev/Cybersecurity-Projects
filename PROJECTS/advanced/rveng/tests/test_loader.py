"""
©AngelaMos | 2026
test_loader.py
"""

import json
import os
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest
from rveng.api.app import CHALLENGES_ROOT
from rveng.api.store import MANIFEST, SOURCE, TARGET, load_store


GOOD = "04-name-the-function"
ADDED = "07-added"

WRONG_ANSWERS = [
    '{"category": "patched_bytes", "offset": "0x1154", "patch": "9090"}',
    '{"category": "patched_bytes", "offset": 4436.0, "patch": "9090"}',
    '{"category": "patched_bytes", "offset": 99999, "patch": "9090"}',
    '{"category": "patched_bytes", "offset": 4436, "patch": 9090}',
    '{"category": "patched_bytes", "offset": 4436, "patch": "nop"}',
    '{"category": "found_value", "expected": null}',
    '{"category": "found_value", "expected": 13.37}',
    '{"category": "found_value", "expected": true}',
    '{"category": "found_value", "expected": [1337]}',
    '{"category": "identified_symbol", "name": 5}',
    '{"category": "guess", "expected": 1337}',
    '"check"',
    'null',
]

WRONG_FIELDS = {
    "id": 7,
    "module": None,
    "title": None,
    "mission": None,
    "gate": "0x40114d",
}


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    shutil.copytree(CHALLENGES_ROOT / GOOD, tmp_path / GOOD)
    shutil.copytree(CHALLENGES_ROOT / GOOD, tmp_path / ADDED)
    _rewrite(tmp_path, id = ADDED)
    return tmp_path


@pytest.fixture()
def locked(root: Path) -> Iterator[Path]:
    folder = root / ADDED
    folder.chmod(0)
    yield root
    folder.chmod(0o700)


def _rewrite(root: Path, **changes: object) -> None:
    path = root / ADDED / MANIFEST
    path.write_text(json.dumps(json.loads(path.read_text()) | changes))


def _loaded(root: Path) -> list[str]:
    return [challenge.id for challenge in load_store(root).list()]


def test_added_folder_is_loaded(root: Path):
    assert _loaded(root) == [GOOD, ADDED]


@pytest.mark.parametrize("answer", WRONG_ANSWERS)
def test_wrong_answer_is_skipped_and_the_log_names_the_folder(
    root: Path,
    caplog: pytest.LogCaptureFixture,
    answer: str
):
    _rewrite(root, answer = json.loads(answer))
    assert _loaded(root) == [GOOD]
    assert ADDED in caplog.text


@pytest.mark.parametrize("field, value", WRONG_FIELDS.items())
def test_wrong_field_is_skipped(root: Path, field: str, value: object):
    _rewrite(root, **{field: value})
    assert _loaded(root) == [GOOD]


@pytest.mark.parametrize("field", ["id", "module", "title", "mission", "answer"])
def test_missing_field_is_skipped(root: Path, field: str):
    path = root / ADDED / MANIFEST
    manifest = json.loads(path.read_text())
    del manifest[field]
    path.write_text(json.dumps(manifest))
    assert _loaded(root) == [GOOD]


@pytest.mark.parametrize(
    "name, content",
    [
        (MANIFEST,
         b"{ not valid json"),
        (MANIFEST,
         b"[]"),
        (MANIFEST,
         b'{"title": "caf\xe9"}'),
        (SOURCE,
         b"/* caf\xe9 */ int main(void) { return 0; }\n"),
    ],
    ids = [
        "manifest is broken JSON",
        "manifest is a list",
        "manifest is not UTF-8",
        "source is not UTF-8"
    ]
)
def test_unreadable_file_is_skipped(root: Path, name: str, content: bytes):
    (root / ADDED / name).write_bytes(content)
    assert _loaded(root) == [GOOD]


@pytest.mark.parametrize("name", [MANIFEST, TARGET, SOURCE])
def test_folder_that_lacks_a_file_is_skipped_and_the_log_names_it(
    root: Path,
    caplog: pytest.LogCaptureFixture,
    name: str
):
    (root / ADDED / name).unlink()
    assert _loaded(root) == [GOOD]
    assert ADDED in caplog.text


@pytest.mark.skipif(os.geteuid() == 0, reason = "root may enter every folder")
def test_folder_that_may_not_be_entered_is_skipped_and_the_log_names_it(
    locked: Path,
    caplog: pytest.LogCaptureFixture
):
    assert _loaded(locked) == [GOOD]
    assert ADDED in caplog.text


def test_file_beside_the_folders_does_not_keep_them_from_loading(root: Path):
    (root / "README.md").touch()
    assert _loaded(root) == [GOOD, ADDED]


def test_reused_id_does_not_replace_the_first_challenge(
    root: Path,
    caplog: pytest.LogCaptureFixture
):
    _rewrite(root, id = GOOD, title = "Copy")
    challenge = load_store(root).get(GOOD)
    assert challenge is not None
    assert challenge.title == "Name the function"
    assert ADDED in caplog.text
