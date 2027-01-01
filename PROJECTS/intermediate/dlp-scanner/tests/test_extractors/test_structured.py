"""
©AngelaMos | 2026
test_structured.py

Tests for scanning JSON, YAML, CSV, Parquet, and Avro files

Card numbers and SSNs have to be found in every type they are stored in. The
files in TestExpansion expand to far more than their size, and some tests
measure how much memory that takes. XML is tested in test_file_coverage.py.

Tests:
  JsonExtractor, ParquetExtractor, AvroExtractor - numbers and size limits
  YamlExtractor - numbers, aliases, and custom tags
  CsvExtractor - files with a single column

Connects to:
  file_scanner.py - FileScanner
  structured.py, base.py - YamlExtractor and open_source()
"""

import json
import random
import string
import sys
import tracemalloc
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, UTC
from pathlib import Path
from typing import Any

import fastavro
import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from dlp_scanner.config import ScanConfig
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.extractors.base import open_source
from dlp_scanner.extractors.structured import YamlExtractor
from dlp_scanner.models import ScanResult
from dlp_scanner.scanners.file_scanner import FileScanner


MB = 1024 * 1024
CARD = 4532015112830366
SSN = 456789012


def _scan(path: Path) -> ScanResult:
    """
    Scan a file with the default configuration
    """
    return FileScanner(ScanConfig(), DetectorRegistry()).scan(str(path))


def _rules(path: Path) -> list[str]:
    """
    List the rules that report something in a file that can be read
    """
    result = _scan(path)
    assert result.errors == []
    assert result.targets_scanned == 1
    return [finding.rule_id for finding in result.findings]


@contextmanager
def _arrow_memory() -> Iterator[Any]:
    """
    Track the memory that Arrow takes
    """
    default_pool = pa.default_memory_pool()
    pool = pa.proxy_memory_pool(default_pool)
    pa.set_memory_pool(pool)
    try:
        yield pool
    finally:
        pa.set_memory_pool(default_pool)


def _write_avro(path: Path, kind: Any, value: Any) -> None:
    """
    Write one record with one field called card
    """
    fields = [{"name": "card", "type": kind}]
    schema = {"type": "record", "name": "payment", "fields": fields}
    with path.open("wb") as f:
        fastavro.writer(f, schema, [{"card": value}])


class TestNumbers:
    @pytest.mark.parametrize(
        ("name",
         "content",
         "rule_id"),
        [
            ("a.json",
             f'{{"card": {CARD}}}',
             "FIN_CREDIT_CARD_VISA"),
            ("a.json",
             f'{{"ssn": {SSN}}}',
             "PII_SSN"),
            (
                "a.json",
                f'[{{"payments": [{{"card": {CARD}.0}}]}}]',
                "FIN_CREDIT_CARD_VISA"
            ),
            ("a.yaml",
             f"card: {CARD}\n",
             "FIN_CREDIT_CARD_VISA"),
            ("a.yaml",
             "staff:\n  - ssn: 012345678\n",
             "PII_SSN"),
        ],
    )
    def test_text_formats(
        self,
        tmp_path: Path,
        name: str,
        content: str,
        rule_id: str,
    ) -> None:
        (tmp_path / name).write_text(content)
        assert _rules(tmp_path / name) == [rule_id]

    @pytest.mark.parametrize(
        ("kind",
         "value"),
        [
            ("long",
             CARD),
            (["null",
              "long"],
             CARD),
            ("double",
             float(CARD)),
            ("bytes",
             str(CARD).encode()),
            ({
                "type": "array",
                "items": "long"
            },
             [CARD]),
            ({
                "type": "map",
                "values": "long"
            },
             {
                 "visa": CARD
             }),
        ],
    )
    def test_avro_fields(self, tmp_path: Path, kind: Any, value: Any) -> None:
        _write_avro(tmp_path / "a.avro", kind, value)
        assert _rules(tmp_path / "a.avro") == ["FIN_CREDIT_CARD_VISA"]

    @pytest.mark.parametrize(
        "column",
        [
            pa.array([CARD]),
            pa.array([float(CARD),
                      None]),
            pa.array([str(CARD)]),
            pa.array([str(CARD)]).dictionary_encode(),
            pa.array([[CARD]]),
            pa.array([{
                "number": CARD
            }]),
            pa.array([str(CARD).encode()]),
            pa.array([CARD],
                     type = pa.decimal128(20,
                                          0)),
        ],
        ids = lambda column: str(column.type),
    )
    def test_parquet_columns(self, tmp_path: Path, column: Any) -> None:
        pq.write_table(pa.table({"card": column}), tmp_path / "a.parquet")
        assert _rules(tmp_path / "a.parquet") == ["FIN_CREDIT_CARD_VISA"]

    def test_columns_of_other_types_do_not_stop_the_scan(self, tmp_path: Path) -> None:
        now = datetime.now(UTC)
        table = pa.table(
            {
                "active": [True],
                "seen": [now],
                "day": [now.date()],
                "took": [now - now],
                "nothing": pa.nulls(1),
                "card": [CARD],
            }
        )
        pq.write_table(table, tmp_path / "a.parquet")
        assert _rules(tmp_path / "a.parquet") == ["FIN_CREDIT_CARD_VISA"]

    def test_ids_times_and_measurements_are_not_reported(self, tmp_path: Path) -> None:
        rng = random.Random(6)
        rows = [
            {
                "id": rng.randrange(10**8,
                                    10**9),
                "customer": rng.randrange(2 * 10**9,
                                          10**10),
                "created": 1766400000 + i * 37,
                "created_ms": 1766400000000 + i * 37,
                "score": rng.random(),
                "price": round(rng.random() * 100,
                               2),
            } for i in range(400)
        ]
        (tmp_path / "a.json").write_text(json.dumps(rows))
        pq.write_table(pa.Table.from_pylist(rows), tmp_path / "a.parquet")
        (tmp_path / "a.yaml").write_text(
            "".join(f"- {json.dumps(row)}\n" for row in rows)
        )
        for name in ("a.json", "a.parquet", "a.yaml"):
            assert _rules(tmp_path / name) == [], name


class TestExpansion:
    """
    Every file here is small, so what comes out of it may have 1 MB
    """
    LIMIT = "expands past its limit of 1 MB"

    def _assert_stopped(self, path: Path, findings: int = 0) -> None:
        """
        Check that a scan stops at the limit, and what it finds before that
        """
        assert 100 * path.stat().st_size < 2 * MB
        result = _scan(path)
        assert len(result.findings) == findings
        assert result.errors == [f"Not fully scanned: {path} ({self.LIMIT})"]
        assert result.targets_scanned == 0

    @pytest.mark.parametrize("store_schema", [True, False])
    def test_text_that_many_parquet_rows_share_stays_shared(
        self,
        tmp_path: Path,
        store_schema: bool,
    ) -> None:
        texts = pa.array(["SSN 456-78-9012", "x" * 300_000])
        column = pa.DictionaryArray.from_arrays(pa.array([0] + [1] * 400), texts)
        path = tmp_path / "a.parquet"
        pq.write_table(
            pa.table({"note": column}),
            path,
            compression = "zstd",
            store_schema = store_schema,
        )
        with _arrow_memory() as pool:
            self._assert_stopped(path, findings = 1)
        assert 0 < pool.max_memory() < 10 * MB

    @pytest.mark.parametrize(
        "column",
        [
            pa.array(["x" * 3_000_000]),
            pa.array([b"x" * 60_000] * 50,
                     type = pa.binary(60_000)),
        ],
        ids = ["text",
               "fixed length"],
    )
    def test_parquet_rows_that_would_fill_the_memory_are_not_loaded(
        self,
        tmp_path: Path,
        column: Any,
    ) -> None:
        path = tmp_path / "a.parquet"
        pq.write_table(pa.table({"x": column}), path, compression = "zstd")
        with _arrow_memory() as pool:
            self._assert_stopped(path)
        assert pool.max_memory() < MB

    @pytest.mark.parametrize(
        "row",
        [[7] * 3_000_000,
         {
             "sizes": [7] * 3_000_000
         }],
        ids = ["list",
               "list in a struct"],
    )
    def test_parquet_list_that_is_too_long_is_not_converted(
        self,
        tmp_path: Path,
        row: Any,
    ) -> None:
        path = tmp_path / "a.parquet"
        pq.write_table(pa.table({"x": [row]}), path, compression = "zstd")
        tracemalloc.start()
        self._assert_stopped(path)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert peak < 10 * MB

    def test_rows_before_a_parquet_row_group_that_is_too_large(
        self,
        tmp_path: Path,
    ) -> None:
        path = tmp_path / "a.parquet"
        schema = pa.schema({"note": pa.string()})
        with pq.ParquetWriter(path, schema, compression = "zstd") as writer:
            for text in ("SSN 456-78-9012", "x" * 3_000_000):
                writer.write_table(pa.table({"note": [text]}))
        self._assert_stopped(path, findings = 1)

    @pytest.mark.parametrize(
        "codec",
        [
            "deflate",
            "bzip2",
            "xz",
            pytest.param(
                "zstandard",
                marks = pytest.mark.skipif(
                    sys.version_info.minor < 14,
                    reason = "zstd is not part of older Python versions",
                ),
            ),
        ],
    )
    def test_avro_block_is_measured_before_it_is_loaded(
        self,
        tmp_path: Path,
        codec: str,
    ) -> None:
        fields = [{"name": "note", "type": "string"}]
        schema = {"type": "record", "name": "r", "fields": fields}
        path = tmp_path / "a.avro"
        with path.open("wb") as f:
            writer = fastavro.write.Writer(f, schema, codec = codec)
            for note in ("SSN 456-78-9012", "x" * 20 * MB):
                writer.write({"note": note})
                writer.flush()

        tracemalloc.start()
        self._assert_stopped(path, findings = 1)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert peak < 15 * MB

    def test_avro_symbol_that_many_records_share(self, tmp_path: Path) -> None:
        kind = {
            "type": "enum",
            "name": "kind",
            "symbols": ["x" * 5000],
        }
        path = tmp_path / "a.avro"
        fields = [{"name": "kind", "type": kind}]
        with path.open("wb") as f:
            fastavro.writer(
                f,
                {
                    "type": "record",
                    "name": "r",
                    "fields": fields
                },
                [{
                    "kind": "x" * 5000
                }] * 500,
            )
        self._assert_stopped(path)

    @pytest.mark.parametrize(
        ("name",
         "content"),
        [
            ("a.json",
             json.dumps({"k" * 5000: [1] * 1000})),
            ("a.yaml",
             f"a: &a {'x' * 5000}\nb: [{', '.join(['*a'] * 1000)}]\n"),
        ],
        ids = ["key of a list",
               "alias of a text"],
    )
    def test_text_that_is_repeated_in_front_of_or_as_a_value(
        self,
        tmp_path: Path,
        name: str,
        content: str,
    ) -> None:
        (tmp_path / name).write_text(content)
        self._assert_stopped(tmp_path / name)

    def test_repetitive_table_is_read_although_its_labels_are_long(
        self,
        tmp_path: Path,
    ) -> None:
        count = 60_000
        table = pa.table(
            {
                "battery_voltage_is_below_limit": [0] * count,
                "deployment_region": ["eu-1"] * count,
                "minutes_since_last_restart": [i // 50 for i in range(count)],
                "note": ["ok"] * (count - 1) + ["SSN 456-78-9012"],
            }
        )
        path = tmp_path / "a.parquet"
        pq.write_table(table, path, compression = "zstd")
        labels = sum(len(name) for name in table.column_names) * count
        assert labels > 2 * max(MB, 100 * path.stat().st_size)
        assert _rules(path) == ["PII_SSN"]


class TestYaml:
    def _bomb(self, levels: int) -> str:
        """
        Build a file in which every level repeats the one before nine times
        """
        lines = ["a0: &a0 [" + ", ".join(["lol"] * 9) + "]"]
        lines += [
            f"a{level}: &a{level} [" + ", ".join([f"*a{level - 1}"] * 9) + "]"
            for level in range(1, levels)
        ]
        return "\n".join(lines) + "\n"

    @pytest.mark.parametrize("levels", [3, 6, 30])
    def test_aliases_do_not_multiply_the_text(
        self,
        tmp_path: Path,
        levels: int
    ) -> None:
        path = tmp_path / "bomb.yaml"
        path.write_text(self._bomb(levels))
        with open_source(path) as source:
            chunks = list(YamlExtractor().extract(source))
        assert "".join(chunk.text for chunk in chunks).count("lol") == 9

    def test_value_behind_an_alias_is_found(self, tmp_path: Path) -> None:
        path = tmp_path / "a.yaml"
        path.write_text(f"{self._bomb(20)}staff: &s [{{ssn: 456-78-9012}}]\ncopy: *s\n")
        assert _rules(path) == ["PII_SSN"]

    def test_alias_to_itself(self, tmp_path: Path) -> None:
        path = tmp_path / "a.yaml"
        path.write_text("a: &a {b: *a, ssn: 456-78-9012}\n")
        assert _rules(path) == ["PII_SSN"]

    def test_merged_mappings(self, tmp_path: Path) -> None:
        path = tmp_path / "a.yaml"
        path.write_text("base: &b {ssn: 456-78-9012}\nbob:\n  <<: *b\n  city: Berlin\n")
        assert _rules(path) == ["PII_SSN"]

    def test_custom_tags_and_types(self, tmp_path: Path) -> None:
        path = tmp_path / "a.yaml"
        path.write_text(
            "Password: !Ref DbPassword\n"
            "born: 1987-03-15\nactive: yes\nnothing: ~\n"
            "Ssn: !Sub 456-78-9012\n"
        )
        assert _rules(path) == ["PII_SSN"]


class TestOneColumnCsv:
    @pytest.mark.parametrize("rows", [1, 3, 40])
    @pytest.mark.parametrize("suffix", ["csv", "tsv"])
    @pytest.mark.parametrize(
        ("heading",
         "rule_id"),
        [
            ("ssn",
             "PII_SSN"),
            ("email",
             "PII_EMAIL"),
            ("card",
             "FIN_CREDIT_CARD_VISA"),
        ],
    )
    def test_every_row_is_found(
        self,
        tmp_path: Path,
        rows: int,
        suffix: str,
        heading: str,
        rule_id: str,
    ) -> None:
        rng = random.Random(rows)

        def value() -> str:
            """
            Pick a value that fits the heading
            """
            if heading == "ssn":
                return f"{rng.randint(100, 665)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}"
            if heading == "email":
                return "".join(rng.choices(string.ascii_lowercase, k = 7)) + "@corp.org"
            return rng.choice(
                ["4532015112830366",
                 "4916338506082832",
                 "4539578763621486"]
            )

        path = tmp_path / f"a.{suffix}"
        path.write_text(f"{heading}\n" + "".join(f"{value()}\n" for _ in range(rows)))
        assert _rules(path) == [rule_id] * rows
