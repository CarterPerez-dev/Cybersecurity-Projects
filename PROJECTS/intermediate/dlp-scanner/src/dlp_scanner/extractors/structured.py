"""
©AngelaMos | 2026
structured.py

Reads CSV, JSON, XML, YAML, Parquet, and Avro files

A value is written behind the name of its column, key, or element,
because a number means little without one. JSON, XML, and YAML that does
not parse is read as plain text instead. The XML and YAML parsers drop
comments, so a secret in one is not found. The libraries for Parquet and
Avro load large blocks at once, so each is measured before that.

Key exports:
  CsvExtractor, JsonExtractor, XmlExtractor - .csv, .tsv, .json, and .xml
  YamlExtractor - .yaml and .yml
  ParquetExtractor, AvroExtractor - .parquet and .avro

Connects to:
  file_scanner.py - creates the extractors
  tables.py, values.py - put the names in front of the values
  plaintext.py - encodings, and the way to read what does not parse
  limits.py - ExpansionLimit, a separate one for each JSON and YAML file
"""

import bz2
import csv
import json
import lzma
import sys
import zlib
from collections.abc import Callable, Iterator
from dataclasses import replace
from functools import partial
from io import TextIOWrapper
from typing import Any

import structlog

from dlp_scanner.constants import MB_BYTES
from dlp_scanner.extractors.base import Source
from dlp_scanner.extractors.plaintext import (
    PlaintextExtractor,
    detect_encoding,
    guess_encoding,
)
from dlp_scanner.extractors.tables import chunk_rows
from dlp_scanner.extractors.values import chunk_values, label_values
from dlp_scanner.limits import ExpansionLimit
from dlp_scanner.models import TextChunk


log = structlog.get_logger()

CSV_DELIMITERS: str = ",;\t|"
CSV_SAMPLE_CHARS: int = 4096
CSV_MAX_FIELD_CHARS: int = 2**31 - 1
PARQUET_BATCH_ROWS: int = 5000

AVRO_DECOMPRESSORS: dict[str,
                         Callable[[],
                                  Any]] = {
                                      "bzip2": bz2.BZ2Decompressor,
                                      "deflate":
                                      partial(zlib.decompressobj,
                                              -zlib.MAX_WBITS),
                                      "xz": lzma.LZMADecompressor,
                                  }
if sys.version_info >= (3, 14):
    from compression.zstd import ZstdDecompressor

    AVRO_DECOMPRESSORS["zstandard"] = ZstdDecompressor

csv.field_size_limit(CSV_MAX_FIELD_CHARS)


class CsvExtractor:
    """
    Extracts text from CSV and TSV files
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return frozenset({".csv", ".tsv"})

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Read CSV row by row and name every cell after its column
        """
        text = TextIOWrapper(
            source.file,
            encoding = detect_encoding(source.file),
            errors = "replace",
            newline = "",
        )
        dialect = _detect_dialect(text.read(CSV_SAMPLE_CHARS), source.location.uri)
        text.seek(0)
        yield from chunk_rows(
            csv.reader(text,
                       dialect),
            replace(source.location,
                    line = 1),
        )


class JsonExtractor:
    """
    Extracts text values from JSON files
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return frozenset({".json"})

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Parse JSON and name every value after its key path
        """
        yield from _values_or_text(source, _read_json)


class XmlExtractor:
    """
    Extracts text from XML files using defusedxml
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return frozenset({".xml"})

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Parse XML safely and extract all text content
        """
        yield from _values_or_text(source, _read_xml)


class YamlExtractor:
    """
    Extracts text from YAML files
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return frozenset({".yaml", ".yml"})

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Parse every YAML document safely and name every value after its key path
        """
        yield from _values_or_text(source, _read_yaml)


class ParquetExtractor:
    """
    Extracts text from Parquet files
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return frozenset({".parquet"})

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Read a Parquet file column by column, except for dates and flags

        A text that many rows have in common is stored once. The library only
        keeps it that way if it is told to read the column as a dictionary
        """
        import pyarrow.parquet as pq

        metadata = pq.read_metadata(source.file)
        paths = [metadata.schema.column(i).path for i in range(metadata.num_columns)]
        with pq.ParquetFile(source.file,
                            metadata = metadata,
                            read_dictionary = paths) as table:
            values = _read_columns(table, source.expansion)
            yield from chunk_values(values, source.location)


class AvroExtractor:
    """
    Extracts text from Avro files
    """
    @property
    def supported_extensions(self) -> frozenset[str]:
        """
        File extensions this extractor handles
        """
        return frozenset({".avro"})

    def extract(self, source: Source) -> Iterator[TextChunk]:
        """
        Read an Avro file record by record
        """
        values = (
            text for record in _read_records(source)
            for text in label_values(record, expansion = source.expansion)
        )
        yield from chunk_values(values, source.location)


def _read_columns(table: Any, expansion: ExpansionLimit) -> Iterator[str]:
    """
    Read the values of a Parquet table, one row group after the other
    """
    from pyarrow import types

    names = [
        field.name
        for field in table.schema_arrow
        if not (types.is_temporal(field.type) or types.is_boolean(field.type))
    ]
    for number in range(table.num_row_groups):
        _check_row_group(table, number, expansion)
        for batch in table.iter_batches(
                PARQUET_BATCH_ROWS,
                row_groups = [number],
                columns = names,
        ):
            expansion.check(batch.nbytes)
            for name, column in zip(batch.schema.names, batch.columns, strict = True):
                for value in column:
                    yield from label_values(value.as_py(), name, expansion)


def _check_row_group(table: Any, number: int, expansion: ExpansionLimit) -> None:
    """
    Stop a row group that would fill the memory, before any of it is loaded

    Values of a fixed length are written out for every row, also if they are
    all the same. How many items a list has is not known before it is loaded.
    The metadata of a column would tell, but reading that of a damaged file
    makes the library end the whole process
    """
    group = table.metadata.row_group(number)
    rows = min(group.num_rows, PARQUET_BATCH_ROWS)
    columns = map(table.schema.column, range(len(table.schema)))
    fixed_lengths = sum(column.length for column in columns)
    expansion.check(max(group.total_byte_size, rows * fixed_lengths))


def _read_records(source: Source) -> Iterator[Any]:
    """
    Read the records of an Avro file, one block after the other

    The library expands a block as a whole, so each is measured before that
    """
    from fastavro import block_reader

    blocks = block_reader(source.file)
    start = source.file.tell()

    while source.file.read(1):
        source.file.seek(start)
        if blocks.codec in AVRO_DECOMPRESSORS:
            _check_block(source, AVRO_DECOMPRESSORS[blocks.codec]())
            source.file.seek(start)
        yield from next(blocks)
        start = source.file.tell()


def _check_block(source: Source, decompressor: Any) -> None:
    """
    Stop a block of an Avro file that would fill the memory

    It starts with the number of its records, and its data comes next. That is
    decompressed piece by piece, and nothing of it is kept. zlib hands back
    what it has not used yet, while the others keep it to themselves
    """
    from fastavro import schemaless_reader

    _record_count = schemaless_reader(source.file, "long")
    data = schemaless_reader(source.file, "bytes")
    size = 0

    while not decompressor.eof:
        size += len(decompressor.decompress(data, MB_BYTES))
        source.expansion.check(size)
        data = getattr(decompressor, "unconsumed_tail", b"")
        if not data and getattr(decompressor, "needs_input", True):
            break


def _values_or_text(
    source: Source,
    read_values: Callable[[bytes],
                          Iterator[str]],
) -> Iterator[TextChunk]:
    """
    Yield the parsed values of a file, or its plain text if it does not parse

    JSON Lines, template tags and broken markup are all readable as text
    """
    try:
        values = read_values(source.file.read())
    except Exception:
        log.info("scanning_as_plain_text", file = source.location.uri)
        source.file.seek(0)
        yield from PlaintextExtractor().extract(source)
        return

    yield from chunk_values(values, source.location)


def _read_json(content: bytes) -> Iterator[str]:
    """
    Parse a JSON file and list its values
    """
    return label_values(
        json.loads(content),
        expansion = ExpansionLimit(len(content)),
    )


def _read_yaml(content: bytes) -> Iterator[str]:
    """
    Parse every document of a YAML file and list the values

    The base loader keeps scalars as they are written. An SSN that starts
    with a zero would lose it as a number
    """
    from ruamel.yaml import YAML

    text = content.decode(guess_encoding(content))
    return label_values(
        list(YAML(typ = "base").load_all(text)),
        expansion = ExpansionLimit(len(content)),
    )


def _read_xml(content: bytes) -> Iterator[str]:
    """
    Parse an XML file and list its values
    """
    import defusedxml.ElementTree as ET

    return _label_elements(ET.fromstring(content))


def _label_elements(root: Any) -> Iterator[str]:
    """
    Name the text and attributes of XML elements after the elements
    """
    for elem in root.iter():
        if elem.text and elem.text.strip():
            yield f"{_local_name(elem.tag)}: {elem.text.strip()}"
        if elem.tail and elem.tail.strip():
            yield elem.tail.strip()
        for name, value in elem.attrib.items():
            if value.strip():
                yield f"{_local_name(name)}: {value.strip()}"


def _local_name(tag: str) -> str:
    """
    Drop the namespace from an XML element or attribute name
    """
    return tag.rpartition("}")[2]


def _detect_dialect(sample: str, name: str) -> type[csv.Dialect]:
    """
    Guess the CSV dialect, falling back to the one the extension stands for
    """
    try:
        return csv.Sniffer().sniff(sample, delimiters = CSV_DELIMITERS)
    except csv.Error:
        return csv.excel_tab if name.lower().endswith(".tsv") else csv.excel
