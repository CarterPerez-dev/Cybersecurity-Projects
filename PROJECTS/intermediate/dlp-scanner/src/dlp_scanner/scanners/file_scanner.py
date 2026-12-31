"""
©AngelaMos | 2026
file_scanner.py

Scans a file, or all files below a folder

Finds the extractor for a file by its extension and scans every chunk of
text as soon as it is read. A file only counts as scanned once it was
read to its end. The extensions, exclude patterns, and size limit of the
config are for the files that a folder scan comes across. A file that is
named on the command line is read whatever they say, or reported if it is
binary and of an unknown type.

Key exports:
  FileScanner - scan() for a file or a folder

Connects to:
  engine.py - creates the scanner
  extractors/ - one extractor for each file type
  registry.py, scoring.py - find the matches and build the findings
  errors.py - record_error() for what could not be read
"""

import fnmatch
from collections.abc import Iterator
from datetime import datetime, UTC
from pathlib import Path
from stat import S_ISREG

from dlp_scanner.config import ScanConfig
from dlp_scanner.constants import MB_BYTES, SCANNABLE_EXTENSIONS
from dlp_scanner.detectors.base import DetectorMatch
from dlp_scanner.detectors.registry import DetectorRegistry
from dlp_scanner.errors import ExtractionError, describe_failure, record_error
from dlp_scanner.extractors.archive import ArchiveExtractor
from dlp_scanner.extractors.base import Extractor, Source, open_source
from dlp_scanner.extractors.email import (
    EmlExtractor,
    MsgExtractor,
)
from dlp_scanner.extractors.members import MemberExtractor
from dlp_scanner.extractors.office import (
    DocxExtractor,
    XlsExtractor,
    XlsxExtractor,
)
from dlp_scanner.extractors.pdf import PDFExtractor
from dlp_scanner.extractors.plaintext import (
    PlaintextExtractor,
    looks_binary,
    read_sample,
)
from dlp_scanner.extractors.structured import (
    AvroExtractor,
    CsvExtractor,
    JsonExtractor,
    ParquetExtractor,
    XmlExtractor,
    YamlExtractor,
)
from dlp_scanner.models import ScanResult
from dlp_scanner.scoring import ReportPolicy, matches_to_findings


COMPOUND_SUFFIXES: tuple[str, ...] = (".tar.gz", ".tar.bz2")
ENV_SUFFIX: str = ".env"


class FileScanner:
    """
    Scans files in a directory tree for sensitive data
    """
    def __init__(
        self,
        config: ScanConfig,
        registry: DetectorRegistry,
    ) -> None:
        self._file_config = config.file
        self._policy = ReportPolicy.from_config(config)
        self._registry = registry
        self._extension_map = _build_extension_map()
        self._allowed_extensions = frozenset(self._file_config.include_extensions)

    def scan(self, target: str) -> ScanResult:
        """
        Walk a directory and scan all matching files
        """
        result = ScanResult()
        target_path = Path(target)

        try:
            if target_path.is_file():
                self._scan_file(target_path, result)
            elif target_path.is_dir():
                self._scan_directory(target_path, result)
            else:
                record_error(result, f"Target not found: {target}")
        except OSError as exc:
            self._record_failure(target_path, exc, result)

        result.scan_completed_at = datetime.now(UTC)
        return result

    def _scan_directory(
        self,
        directory: Path,
        result: ScanResult,
    ) -> None:
        """
        Recursively walk a directory and scan matching files
        """
        max_size_mb = self._file_config.max_file_size_mb

        for path in self._walk(directory, result):
            if _get_full_suffix(path) not in self._allowed_extensions:
                continue

            try:
                status = path.stat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                self._record_failure(path, exc, result)
                continue

            if not S_ISREG(status.st_mode) or status.st_size == 0:
                continue

            if status.st_size > max_size_mb * MB_BYTES:
                record_error(result, f"Skipped, over {max_size_mb} MB: {path}")
                continue

            self._scan_file(path, result)

    def _walk(self, directory: Path, result: ScanResult) -> Iterator[Path]:
        """
        Yield the files below a directory and record folders that cannot be read
        """
        def record(exc: OSError) -> None:
            """
            Report a folder that could not be listed
            """
            self._record_failure(Path(exc.filename or directory), exc, result)

        for folder, subfolders, names in directory.walk(on_error = record):
            subfolders[:] = [
                name for name in subfolders if self._file_config.recursive
                and not self._is_excluded(folder / name, directory)
            ]
            for name in names:
                if not self._is_excluded(folder / name, directory):
                    yield folder / name

    def _scan_file(
        self,
        path: Path,
        result: ScanResult,
    ) -> None:
        """
        Run detection on the text of a file and count the file once it was read
        """
        other_versions: list[DetectorMatch] = []

        try:
            with open_source(path) as source:
                extractor = self._find_extractor(path, source)
                for chunk in extractor.extract(source):
                    if not chunk.is_other_version:
                        other_versions = []
                    matches = self._registry.detect(chunk.text)
                    findings = matches_to_findings(
                        matches,
                        chunk.text,
                        chunk.location,
                        self._policy,
                        other_versions,
                    )
                    result.findings.extend(findings)
                    other_versions = other_versions + matches
        except Exception as exc:
            self._record_failure(path, exc, result)
            return

        result.targets_scanned += 1

    def _find_extractor(self, path: Path, source: Source) -> Extractor:
        """
        Find the extractor for the type of a file

        A file of an unknown type is read as plain text, unless it is binary
        """
        extractor = self._extension_map.get(_get_full_suffix(path))
        if extractor is not None:
            return extractor

        if looks_binary(read_sample(source.file)):
            raise ExtractionError("unsupported file type")
        return PlaintextExtractor()

    def _record_failure(
        self,
        path: Path,
        exc: Exception,
        result: ScanResult,
    ) -> None:
        """
        Report a path that was not, or not completely, scanned
        """
        record_error(result, f"Not fully scanned: {path} ({describe_failure(exc)})")

    def _is_excluded(
        self,
        path: Path,
        base: Path,
    ) -> bool:
        """
        Check if a path matches any exclude pattern

        A pattern is compared with the name and with the path below the
        scanned folder. Where that folder itself is does not matter
        """
        names = (path.name, str(path.relative_to(base)))
        return any(
            fnmatch.fnmatch(name,
                            pattern)
            for name in names
            for pattern in self._file_config.exclude_patterns
        )


def _build_extension_map() -> dict[str, Extractor]:
    """
    Build a mapping from file extension to extractor instance

    Archives and mails find the extractor for a file inside them in the same
    mapping
    """
    ext_map: dict[str, Extractor] = {}
    members = MemberExtractor(lambda name: ext_map.get(_get_full_suffix(Path(name))))

    extractors: list[Extractor] = [
        PlaintextExtractor(),
        PDFExtractor(),
        DocxExtractor(),
        XlsxExtractor(),
        XlsExtractor(),
        CsvExtractor(),
        JsonExtractor(),
        XmlExtractor(),
        YamlExtractor(),
        ParquetExtractor(),
        AvroExtractor(),
        ArchiveExtractor(members),
        EmlExtractor(members),
        MsgExtractor(members),
    ]

    for extractor in extractors:
        for ext in extractor.supported_extensions:
            ext_map[ext] = extractor

    return ext_map


def _get_full_suffix(path: Path) -> str:
    """
    Get full suffix including compound extensions

    A file like .env.production tells its type at the start of its name
    """
    name = path.name.lower()
    for compound in COMPOUND_SUFFIXES:
        if name.endswith(compound):
            return compound

    suffix = path.suffix.lower()
    is_env_file = f"{name}.".startswith(f"{ENV_SUFFIX}.")
    return ENV_SUFFIX if is_env_file and suffix not in SCANNABLE_EXTENSIONS else suffix
