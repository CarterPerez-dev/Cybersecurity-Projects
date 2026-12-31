"""
©AngelaMos | 2026
test_api.py

Tests for the routes of the API, on the challenges that ship with rveng

The app runs in this process and keeps progress in memory, except in one test.
GATE_FUNCTION, MAIN, and GATES are addresses in the targets. They fit all six,
because these have their code in the same place. Where a test needs a file that
no challenge has, it patches the fixture gate or makes one up, and serves it.

Tests:
  Challenges - the list, details without the answer, and 404
  Views - hex, disassembly, graph, xrefs, strings, and bad requests
  ELF view - the entry point and the names of functions, but not the sections
  Grading - all three kinds of answers, but not the source for a symbol or patch
  Progress - of one session, after a restart, and for a challenge that is gone
  CORS - which pages may read the API

Connects to:
  app.py, limits.py, store.py - the app with its routes, limits, and stores
  patch.py, elf.py - change the fixture
"""

import struct
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from rveng.api.app import create_app
from rveng.api.limits import (
    MAX_ANSWER_LEN,
    MAX_DISASM_BYTES,
    MAX_HEX_BYTES,
    MAX_SESSION_LEN,
)
from rveng.api.store import ChallengeStore, InMemoryProgress, SqliteProgress
from rveng.engine import patch
from rveng.engine.challenge import Challenge, FoundValue
from rveng.engine.elf import ST_SIZE, SYM_SIZE, ElfImage


ELF_MAGIC_LINE = (
    "00000000  7f 45 4c 46 02 01 01 00  "
    "00 00 00 00 00 00 00 00  |.ELF............|"
)

GATE_FUNCTION = 0x401146
MAIN = 0x401164
GATES = {
    "01-read-the-hex": None,
    "02-find-the-entry": None,
    "03-flip-the-gate": 0x40114D,
    "04-name-the-function": 0x40114D,
    "05-find-the-gate": 0x40114D,
    "06-stripped-gate": 0x40114D,
}

BEFORE_CALL_TO_ATOI = 0x1196
NOPS_AND_BND_CALL_TO_ATOI = bytes.fromhex("9090f2e8b2feffff")


@pytest.fixture()
def client() -> TestClient:
    return TestClient(create_app(progress = InMemoryProgress()))


def _added(binary: bytes) -> Challenge:
    """
    Make up a challenge around some bytes
    """
    return Challenge(
        id = "added",
        module = "m",
        title = "t",
        mission = "find it",
        binary = binary,
        source = "",
        answer = FoundValue(1)
    )


def _client_over(binary: bytes) -> TestClient:
    """
    Start an app whose only challenge has these bytes as its target
    """
    store = ChallengeStore([_added(binary)])
    return TestClient(create_app(store = store, progress = InMemoryProgress()))


def test_list_has_the_seed_challenges(client: TestClient):
    body = client.get("/api/challenges").json()
    ids = {c["id"] for c in body}
    assert ids == {
        "01-read-the-hex",
        "02-find-the-entry",
        "03-flip-the-gate",
        "04-name-the-function",
        "05-find-the-gate",
        "06-stripped-gate"
    }


def test_detail_does_not_leak_source_or_answer(client: TestClient):
    body = client.get("/api/challenges/05-find-the-gate").json()
    assert body["category"] == "found_value"
    assert "source" not in body
    assert "answer" not in body
    assert "expected" not in body


def test_missing_challenge_is_404(client: TestClient):
    assert client.get("/api/challenges/nope").status_code == 404


def test_hex_first_line_is_elf_magic(client: TestClient):
    body = client.get("/api/challenges/05-find-the-gate/hex?offset=0&length=16").json()
    assert body["lines"][0] == ELF_MAGIC_LINE


def test_hex_length_is_capped(client: TestClient):
    body = client.get("/api/challenges/05-find-the-gate/hex?length=999999").json()
    assert body["length"] == MAX_HEX_BYTES


def test_hex_past_the_end_is_empty_and_starts_at_the_end(client: TestClient):
    size = client.get("/api/challenges/05-find-the-gate").json()["size"]
    body = client.get("/api/challenges/05-find-the-gate/hex?offset=999999").json()
    assert body == {"base": size, "length": 0, "lines": []}


@pytest.mark.parametrize(
    "view, parameter, value",
    [
        ("hex",
         "offset",
         -1),
        ("hex",
         "length",
         0),
        ("disasm",
         "address",
         -1),
        ("cfg",
         "address",
         -1),
        ("xrefs",
         "target",
         -1),
        ("strings",
         "min_length",
         0),
        ("strings",
         "min_length",
         65),
    ]
)
def test_number_out_of_range_is_422_and_named(
    client: TestClient,
    view: str,
    parameter: str,
    value: int
):
    url = f"/api/challenges/05-find-the-gate/{view}"
    r = client.get(url, params = {parameter: value})
    assert r.status_code == 422
    assert [error["loc"] for error in r.json()["detail"]] == [["query", parameter]]


def test_elf_view_reports_entry_and_functions(client: TestClient):
    body = client.get("/api/challenges/05-find-the-gate/elf").json()
    assert body["entry"] == 0x401060
    names = {f["name"] for f in body["functions"]}
    assert "check" in names and "main" in names


def test_disasm_hides_gate_before_solve(client: TestClient):
    body = client.get(
        "/api/challenges/05-find-the-gate/disasm"
        "?symbol=check&session=fresh"
    ).json()
    assert body["gate_address"] is None
    assert all(i["is_gate"] is False for i in body["instructions"])
    cmp_ins = next(i for i in body["instructions"] if i["mnemonic"] == "cmp")
    assert "0x539" in cmp_ins["op_str"]


def test_disasm_reveals_gate_after_solve(client: TestClient):
    session = "solver"
    client.post(
        "/api/challenges/05-find-the-gate/submit",
        json = {
            "answer": "1337",
            "session": session
        }
    )
    body = client.get(
        "/api/challenges/05-find-the-gate/disasm"
        f"?symbol=check&session={session}"
    ).json()
    assert body["gate_address"] == 0x40114D
    gate = next(i for i in body["instructions"] if i["is_gate"])
    assert gate["mnemonic"] == "cmp"
    assert gate["immediate"] == 1337


@pytest.mark.parametrize("cid, gate", GATES.items())
def test_solving_marks_only_the_gate_of_that_challenge(cid: str, gate: int | None):
    progress = InMemoryProgress()
    progress.mark_solved("solver", cid)
    solver = TestClient(create_app(progress = progress))
    for function, expected in ((GATE_FUNCTION, gate), (MAIN, None)):
        body = solver.get(
            f"/api/challenges/{cid}/disasm?address={function}&session=solver"
        ).json()
        marked = [i["address"] for i in body["instructions"] if i["is_gate"]]
        assert body["gate_address"] == expected
        assert marked == ([] if expected is None else [expected])


def test_disasm_unknown_symbol_is_404(client: TestClient):
    r = client.get("/api/challenges/05-find-the-gate/disasm?symbol=nope")
    assert r.status_code == 404


def test_disasm_of_a_variable_in_bss_is_422(client: TestClient):
    r = client.get("/api/challenges/05-find-the-gate/disasm?symbol=completed.0")
    assert r.status_code == 422
    assert r.json()["detail"] == "symbol has no bytes in the file"


@pytest.mark.parametrize("view", ["disasm", "cfg"])
def test_symbol_over_the_size_limit_is_413(gate_bytes: bytes, view: str):
    image = ElfImage(gate_bytes)
    symtab, check = image.section(".symtab"), image.symbol("check")
    assert symtab is not None
    assert check is not None
    entry = symtab.offset + image.symbols.index(check) * SYM_SIZE
    size = struct.pack("<Q", MAX_DISASM_BYTES + 1)
    client = _client_over(patch.apply(gate_bytes, entry + ST_SIZE, size))
    r = client.get(f"/api/challenges/added/{view}?symbol=check")
    assert r.status_code == 413


@pytest.mark.parametrize(
    "view",
    ["elf",
     "disasm?symbol=check",
     "cfg?symbol=check",
     "xrefs?target=1"]
)
def test_target_that_is_not_an_elf_is_422(view: str):
    r = _client_over(b"MZ, not an ELF").get(f"/api/challenges/added/{view}")
    assert r.status_code == 422
    assert r.json()["detail"] == "not an ELF: missing ELF magic"


def test_strings_finds_the_secret(client: TestClient):
    body = client.get("/api/challenges/05-find-the-gate/strings").json()
    texts = {s["text"] for s in body["strings"]}
    assert "the_flag_is_here" in texts


def test_submit_found_value_correct_reveals_source(client: TestClient):
    r = client.post(
        "/api/challenges/05-find-the-gate/submit",
        json = {
            "answer": "0x539"
        }
    ).json()
    assert r["correct"] is True
    assert "1337" in r["revealed_source"] or "the_flag" in r["revealed_source"]


def test_submit_found_value_wrong_hides_source(client: TestClient):
    r = client.post(
        "/api/challenges/05-find-the-gate/submit",
        json = {
            "answer": "42"
        }
    ).json()
    assert r["correct"] is False
    assert r["revealed_source"] is None


def test_submit_identified_symbol(client: TestClient):
    r = client.post(
        "/api/challenges/04-name-the-function/submit",
        json = {
            "answer": "judge"
        }
    ).json()
    assert r["correct"] is True


def test_submit_patched_bytes_correct(client: TestClient):
    r = client.post(
        "/api/challenges/03-flip-the-gate/submit",
        json = {
            "answer": "9090"
        }
    ).json()
    assert r["correct"] is True


def test_submit_bad_hex_does_not_500(client: TestClient):
    r = client.post("/api/challenges/03-flip-the-gate/submit", json = {"answer": "zz"})
    assert r.status_code == 200
    assert r.json()["correct"] is False


def test_progress_tracks_solves(client: TestClient):
    client.post(
        "/api/challenges/05-find-the-gate/submit",
        json = {
            "answer": "1337",
            "session": "s1"
        }
    )
    body = client.get("/api/progress?session=s1").json()
    assert body["solved"] == ["05-find-the-gate"]
    assert body["total"] == 6


def test_solved_challenge_counts_only_while_it_exists():
    progress = InMemoryProgress()
    progress.mark_solved("s1", "added")
    counts = []
    for challenges in ([_added(b"")], [], [_added(b"")]):
        app = create_app(store = ChallengeStore(challenges), progress = progress)
        body = TestClient(app).get("/api/progress?session=s1").json()
        counts.append((len(body["solved"]), body["total"]))
    assert counts == [(1, 1), (0, 0), (1, 1)]


def test_disasm_resolves_import_call_names(client: TestClient):
    body = client.get("/api/challenges/05-find-the-gate/disasm?symbol=main").json()
    names = {i["call_name"] for i in body["instructions"] if i["call_name"]}
    assert "atoi" in names and "puts" in names


def test_disasm_names_an_import_called_with_a_prefix(gate_bytes: bytes):
    prefixed = patch.apply(gate_bytes, BEFORE_CALL_TO_ATOI, NOPS_AND_BND_CALL_TO_ATOI)
    client = _client_over(prefixed)
    body = client.get("/api/challenges/added/disasm?symbol=main").json()
    names = {i["mnemonic"]: i["call_name"] for i in body["instructions"]}
    assert names["bnd call"] == "atoi"


def test_disasm_exposes_rip_target(client: TestClient):
    body = client.get("/api/challenges/05-find-the-gate/disasm?symbol=main").json()
    targets = {i["rip_target"] for i in body["instructions"]}
    assert 0x402004 in targets


def test_elf_lists_discovered_functions(client: TestClient):
    body = client.get("/api/challenges/05-find-the-gate/elf").json()
    labels = {d["label"] for d in body["discovered"]}
    assert "sub_401146" in labels


def test_cfg_of_check_is_a_diamond(client: TestClient):
    body = client.get("/api/challenges/05-find-the-gate/cfg?symbol=check").json()
    assert len(body["blocks"]) == 4
    assert len(body["edges"]) == 4


def test_xrefs_find_caller_of_check(client: TestClient):
    body = client.get("/api/challenges/05-find-the-gate/xrefs?target=4198726").json()
    assert any(
        r["from_addr"] == 0x4011A6 and r["kind"] == "call" for r in body["references"]
    )


def test_stripped_challenge_disassembles_by_address(client: TestClient):
    elf = client.get("/api/challenges/06-stripped-gate/elf").json()
    assert elf["functions"] == []
    assert any(d["address"] == 0x401146 for d in elf["discovered"])
    dis = client.get("/api/challenges/06-stripped-gate/disasm?address=4198726").json()
    assert dis["instructions"][-1]["mnemonic"] == "ret"


def test_stripped_challenge_grades_found_value(client: TestClient):
    r = client.post(
        "/api/challenges/06-stripped-gate/submit",
        json = {
            "answer": "0x1092"
        }
    ).json()
    assert r["correct"] is True


def test_sqlite_backed_progress_survives_a_fresh_app(tmp_path: Path):
    db = tmp_path / "progress.db"
    first = TestClient(create_app(progress = SqliteProgress(db)))
    first.post(
        "/api/challenges/05-find-the-gate/submit",
        json = {
            "answer": "1337",
            "session": "s1"
        }
    )
    reopened = TestClient(create_app(progress = SqliteProgress(db)))
    body = reopened.get("/api/progress?session=s1").json()
    assert body["solved"] == ["05-find-the-gate"]


def test_hex_challenge_reveals_secret_string(client: TestClient):
    r = client.post(
        "/api/challenges/01-read-the-hex/submit",
        json = {
            "answer": "hidden_in_rodata"
        }
    ).json()
    assert r["correct"] is True
    assert "hidden_in_rodata" in r["revealed_source"]


def test_hex_challenge_wrong_string_hides_source(client: TestClient):
    r = client.post(
        "/api/challenges/01-read-the-hex/submit",
        json = {
            "answer": "wrong_string"
        }
    ).json()
    assert r["correct"] is False
    assert r["revealed_source"] is None


def test_entry_challenge_grades_hex_and_decimal(client: TestClient):
    for answer in ("0x401060", "4198496", "401060h"):
        r = client.post(
            "/api/challenges/02-find-the-entry/submit",
            json = {
                "answer": answer
            }
        ).json()
        assert r["correct"] is True, answer


def test_entry_challenge_matches_engine_header(client: TestClient):
    body = client.get("/api/challenges/02-find-the-entry/elf").json()
    r = client.post(
        "/api/challenges/02-find-the-entry/submit",
        json = {
            "answer": hex(body["entry"])
        }
    ).json()
    assert r["correct"] is True


@pytest.mark.parametrize(
    "length, status",
    [(MAX_ANSWER_LEN,
      200),
     (MAX_ANSWER_LEN + 1,
      413)]
)
def test_answer_is_held_to_its_length_limit(
    client: TestClient,
    length: int,
    status: int
):
    r = client.post(
        "/api/challenges/05-find-the-gate/submit",
        json = {"answer": "1337".rjust(length)}
    )
    assert r.status_code == status


@pytest.mark.parametrize(
    "length, status",
    [(MAX_SESSION_LEN,
      200),
     (MAX_SESSION_LEN + 1,
      422)]
)
def test_session_is_held_to_its_length_limit(
    client: TestClient,
    length: int,
    status: int
):
    challenge, session = "/api/challenges/05-find-the-gate", "s" * length
    answer = {"answer": "1337", "session": session}
    responses = [
        client.get(f"/api/progress?session={session}"),
        client.get(f"{challenge}/disasm?symbol=check&session={session}"),
        client.post(f"{challenge}/submit",
                    json = answer),
    ]
    assert [r.status_code for r in responses] == [status] * len(responses)


@pytest.mark.parametrize(
    "origin, allowed",
    [
        ("http://localhost:5173",
         True),
        ("http://127.0.0.1:8791",
         True),
        ("https://example.com",
         False),
        ("http://localhost.example.com",
         False),
        ("http://localhost:5173.example.com",
         False),
    ]
)
def test_only_pages_served_from_this_machine_may_read_the_api(
    client: TestClient,
    origin: str,
    allowed: bool
):
    r = client.get("/api/challenges", headers = {"origin": origin})
    expected = origin if allowed else None
    assert r.headers.get("access-control-allow-origin") == expected
