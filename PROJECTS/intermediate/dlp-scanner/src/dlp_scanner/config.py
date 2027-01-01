"""
©AngelaMos | 2026
config.py

Settings of a scan, read from .dlp-scanner.yml

Each section of the file has a Pydantic model in which every setting has a
default, so all of them can be left out. A setting that does not exist is
an error, because a typo would otherwise go unnoticed. In the file, the
sections file, database, and network stand below "scan".
allowlists.file_patterns is accepted, but nothing reads it yet.

Key exports:
  ScanConfig - all sections, and the log level that follows from them
  find_config() - looks in the working directory, then in the home directory
  load_config() - reads and validates a file, or returns the defaults

Connects to:
  constants.py - defaults and allowed values
  scan.py - loads the config and puts the command line on top
  engine.py, scoring.py - settings for detection, allowlists, and output
  file_scanner.py, db_scanner.py, network_scanner.py - one section each
"""

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from dlp_scanner.constants import (
    COMPLIANCE_FRAMEWORKS,
    DEFAULT_CONTEXT_WINDOW_TOKENS,
    DEFAULT_DB_MAX_ROWS,
    DEFAULT_DB_SAMPLE_PERCENTAGE,
    DEFAULT_DB_TIMEOUT_SECONDS,
    DEFAULT_DNS_ENTROPY_THRESHOLD,
    DEFAULT_ENTROPY_THRESHOLD,
    DEFAULT_EXCLUDE_PATTERNS,
    DEFAULT_MAX_FILE_SIZE_MB,
    DEFAULT_MIN_CONFIDENCE,
    SCANNABLE_EXTENSIONS,
    ComplianceFramework,
    LogLevel,
    OutputFormat,
    RedactionStyle,
    Severity,
)


class ConfigSection(BaseModel):
    """
    Base for every config section, where an unknown setting is an error
    """
    model_config = ConfigDict(extra = "forbid")


class FileScanConfig(ConfigSection):
    """
    Configuration for file scanning
    """
    max_file_size_mb: int = DEFAULT_MAX_FILE_SIZE_MB
    recursive: bool = True
    exclude_patterns: list[str] = Field(
        default_factory = lambda: list(DEFAULT_EXCLUDE_PATTERNS)
    )
    include_extensions: list[str] = Field(
        default_factory = lambda: sorted(SCANNABLE_EXTENSIONS)
    )


class DatabaseScanConfig(ConfigSection):
    """
    Configuration for database scanning
    """
    sample_percentage: int = DEFAULT_DB_SAMPLE_PERCENTAGE
    max_rows_per_table: int = DEFAULT_DB_MAX_ROWS
    timeout_seconds: int = DEFAULT_DB_TIMEOUT_SECONDS
    exclude_tables: list[str] = Field(default_factory = list)
    include_tables: list[str] = Field(default_factory = list)


class NetworkScanConfig(ConfigSection):
    """
    Configuration for network traffic scanning
    """
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD
    dns_label_entropy_threshold: float = (DEFAULT_DNS_ENTROPY_THRESHOLD)
    max_packets: int = 0


class AllowlistConfig(ConfigSection):
    """
    Allowlists for suppressing known false positives
    """
    values: list[str] = Field(default_factory = list)
    domains: list[str] = Field(default_factory = list)
    file_patterns: list[str] = Field(default_factory = list)


class DetectionConfig(ConfigSection):
    """
    Configuration for detection behavior
    """
    min_confidence: float = DEFAULT_MIN_CONFIDENCE
    severity_threshold: Severity = "low"
    context_window_tokens: int = (DEFAULT_CONTEXT_WINDOW_TOKENS)
    enable_rules: list[str] = Field(default_factory = lambda: ["*"])
    disable_rules: list[str] = Field(default_factory = list)
    allowlists: AllowlistConfig = Field(default_factory = AllowlistConfig)


class ComplianceConfig(ConfigSection):
    """
    Configuration for compliance framework mapping
    """
    frameworks: list[ComplianceFramework] = Field(
        default_factory = lambda: list(COMPLIANCE_FRAMEWORKS)
    )


class OutputConfig(ConfigSection):
    """
    Configuration for output and reporting
    """
    format: OutputFormat = "console"
    output_file: str = ""
    redaction_style: RedactionStyle = "partial"
    verbose: bool = False
    color: bool = True


class LoggingConfig(ConfigSection):
    """
    Configuration for logging behavior

    Without a level, console reports log progress and other formats only
    log warnings
    """
    level: LogLevel | None = None
    json_output: bool = False
    log_file: str = ""


class ScanConfig(ConfigSection):
    """
    Root configuration model for the DLP scanner
    """
    file: FileScanConfig = Field(default_factory = FileScanConfig)
    database: DatabaseScanConfig = Field(default_factory = DatabaseScanConfig)
    network: NetworkScanConfig = Field(default_factory = NetworkScanConfig)
    detection: DetectionConfig = Field(default_factory = DetectionConfig)
    compliance: ComplianceConfig = Field(default_factory = ComplianceConfig)
    output: OutputConfig = Field(default_factory = OutputConfig)
    logging: LoggingConfig = Field(default_factory = LoggingConfig)

    @property
    def log_level(self) -> LogLevel:
        """
        Pick the level to log at for the chosen report format
        """
        if self.output.verbose:
            return "DEBUG"
        if self.logging.level is not None:
            return self.logging.level
        return "INFO" if self.output.format == "console" else "WARNING"


def find_config() -> Path | None:
    """
    Look for a config file in the working directory, then the home directory
    """
    candidates = [
        Path(".dlp-scanner.yml"),
        Path(".dlp-scanner.yaml"),
        Path.home() / ".dlp-scanner.yml",
    ]
    return next((path for path in candidates if path.is_file()), None)


def load_config(path: Path | None = None) -> ScanConfig:
    """
    Load configuration from a YAML file or return defaults
    """
    path = path or find_config()
    if path is None or not path.exists():
        return ScanConfig()

    try:
        raw = YAML(typ = "safe").load(path)
    except YAMLError as exc:
        raise ValueError(f"not valid YAML: {exc}") from exc

    settings = _drop_empty(raw or {})
    if not isinstance(settings, dict):
        raise TypeError("expected a mapping of settings")
    return ScanConfig(**{**settings.pop("scan", {}), **settings})


def _drop_empty(node: Any) -> Any:
    """
    Remove keys without a value, so they fall back to the default
    """
    if not isinstance(node, dict):
        return node
    return {key: _drop_empty(value) for key, value in node.items() if value is not None}
