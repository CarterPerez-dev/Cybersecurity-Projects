"""
©AngelaMos | 2026
constants.py

Defaults, thresholds, and fixed choices of the scanner

The Literal types list what a setting may be. A score is the base score of
a rule plus the boosts from here, so a change to a boost or to
SEVERITY_SCORE_THRESHOLDS moves findings to other levels. The database
types are those to skip, so that a column of an unknown type is scanned.

Key exports:
  Severity, OutputFormat, RedactionStyle, ComplianceFramework - choices
  KNOWN_TEST_VALUES - example values that are not reported by default
  SCANNABLE_EXTENSIONS - file types that a folder scan reads by default

Connects to:
  config.py - defaults and choices of the settings
  detectors/ - boosts, context window, and entropy threshold
  scanners/, extractors/, limits.py - file types, column types, and sizes
  reporters/ - severity colors and SARIF levels
"""

from typing import Literal, get_args


Severity = Literal["critical", "high", "medium", "low"]
OutputFormat = Literal["console", "json", "sarif", "csv"]
RedactionStyle = Literal["partial", "full", "none"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
ComplianceFramework = Literal["HIPAA", "PCI_DSS", "GDPR", "CCPA", "GLBA"]

VALID_FORMATS: frozenset[str] = frozenset(get_args(OutputFormat))
COMPLIANCE_FRAMEWORKS: list[ComplianceFramework] = list(get_args(ComplianceFramework))

SEVERITY_ORDER: dict[Severity,
                     int] = {
                         "critical": 0,
                         "high": 1,
                         "medium": 2,
                         "low": 3,
                     }

SEVERITY_SCORE_THRESHOLDS: list[tuple[float,
                                      Severity]] = [
                                          (0.85,
                                           "critical"),
                                          (0.65,
                                           "high"),
                                          (0.40,
                                           "medium"),
                                          (0.20,
                                           "low"),
                                      ]

DEFAULT_CONTEXT_WINDOW_TOKENS: int = 10
DEFAULT_MIN_CONFIDENCE: float = 0.20
DEFAULT_ENTROPY_THRESHOLD: float = 7.2
DEFAULT_DNS_ENTROPY_THRESHOLD: float = 4.0
DEFAULT_MAX_FILE_SIZE_MB: int = 100
DEFAULT_DB_SAMPLE_PERCENTAGE: int = 5
DEFAULT_DB_MAX_ROWS: int = 10000
DEFAULT_DB_TIMEOUT_SECONDS: int = 30
MIN_DB_SAMPLE_ROWS: int = 100

CHECKSUM_BOOST: float = 0.30
CONTEXT_BOOST_MIN: float = 0.05
CONTEXT_BOOST_MAX: float = 0.35
CONTEXT_BOOST_MIN_FLOOR: float = 0.40
COOCCURRENCE_BOOST: float = 0.15
COOCCURRENCE_DISTANCE_CHARS: int = 500

KNOWN_TEST_VALUES: frozenset[str] = frozenset(
    {
        "123-45-6789",
        "000-00-0000",
        "078-05-1120",
        "219-09-9999",
        "4111111111111111",
        "5500000000000004",
        "340000000000009",
        "6011000000000004",
        "test@example.com",
        "user@test.com",
    }
)

DEFAULT_EXCLUDE_PATTERNS: list[str] = [
    "*.pyc",
    "__pycache__",
    ".git",
    "node_modules",
    ".venv",
    "*.egg-info",
]

ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".zip",
        ".tar",
        ".tar.gz",
        ".tgz",
        ".tar.bz2",
    }
)

SCANNABLE_EXTENSIONS: frozenset[str] = ARCHIVE_EXTENSIONS | frozenset(
    {
        ".pdf",
        ".docx",
        ".xlsx",
        ".xls",
        ".csv",
        ".json",
        ".xml",
        ".yaml",
        ".yml",
        ".txt",
        ".log",
        ".cfg",
        ".ini",
        ".toml",
        ".conf",
        ".eml",
        ".msg",
        ".parquet",
        ".avro",
        ".md",
        ".rst",
        ".html",
        ".htm",
        ".tsv",
        ".py",
        ".js",
        ".ts",
        ".go",
        ".rb",
        ".java",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".rs",
        ".env",
        ".sh",
        ".bat",
        ".ps1",
        ".tf",
        ".hcl",
    }
)

SKIPPED_DB_COLUMN_TYPES_PG: frozenset[str] = frozenset(
    {
        "bool",
        "bytea",
        "date",
        "geography",
        "geometry",
        "halfvec",
        "interval",
        "raster",
        "sparsevec",
        "time",
        "timestamp",
        "timestamptz",
        "timetz",
        "tsvector",
        "uuid",
        "vector",
    }
)

SKIPPED_DB_COLUMN_TYPES_MYSQL: frozenset[str] = frozenset(
    {
        "binary",
        "bit",
        "blob",
        "date",
        "datetime",
        "geomcollection",
        "geometry",
        "geometrycollection",
        "linestring",
        "longblob",
        "mediumblob",
        "multilinestring",
        "multipoint",
        "multipolygon",
        "point",
        "polygon",
        "time",
        "timestamp",
        "tinyblob",
        "varbinary",
        "vector",
        "year",
    }
)

SEVERITY_COLORS: dict[Severity,
                      str] = {
                          "critical": "bold red",
                          "high": "red",
                          "medium": "yellow",
                          "low": "green",
                      }

SARIF_SEVERITY_MAP: dict[Severity,
                         str] = {
                             "critical": "error",
                             "high": "error",
                             "medium": "warning",
                             "low": "note",
                         }

MB_BYTES: int = 1024 * 1024

MAX_ARCHIVE_DEPTH: int = 3
MAX_ARCHIVE_MEMBER_SIZE_MB: int = 50
MAX_ARCHIVE_TOTAL_SIZE_MB: int = 200
ZIP_BOMB_RATIO_THRESHOLD: int = 100
