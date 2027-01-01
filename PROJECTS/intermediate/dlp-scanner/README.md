```ruby
$$$$$$$\  $$\       $$$$$$$\         $$$$$$\   $$$$$$\   $$$$$$\  $$\   $$\ $$\   $$\ $$$$$$$$\ $$$$$$$\
$$  __$$\ $$ |      $$  __$$\       $$  __$$\ $$  __$$\ $$  __$$\ $$$\  $$ |$$$\  $$ |$$  _____|$$  __$$\
$$ |  $$ |$$ |      $$ |  $$ |      $$ /  \__|$$ /  \__|$$ /  $$ |$$$$\ $$ |$$$$\ $$ |$$ |      $$ |  $$ |
$$ |  $$ |$$ |      $$$$$$$  |      \$$$$$$\  $$ |      $$$$$$$$ |$$ $$\$$ |$$ $$\$$ |$$$$$\    $$$$$$$  |
$$ |  $$ |$$ |      $$  ____/        \____$$\ $$ |      $$  __$$ |$$ \$$$$ |$$ \$$$$ |$$  __|   $$  __$$<
$$ |  $$ |$$ |      $$ |            $$\   $$ |$$ |  $$\ $$ |  $$ |$$ |\$$$ |$$ |\$$$ |$$ |      $$ |  $$ |
$$$$$$$  |$$$$$$$$\ $$ |            \$$$$$$  |\$$$$$$  |$$ |  $$ |$$ | \$$ |$$ | \$$ |$$$$$$$$\ $$ |  $$ |
\_______/ \________|\__|             \______/  \______/ \__|  \__|\__|  \__|\__|  \__|\________|\__|  \__|
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2323-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/dlp-scanner)
[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=flat&logo=python&logoColor=white)](https://python.org)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)

> Data Loss Prevention scanner for files, databases, and network traffic.

*This is a quick overview. Security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- Scans files (PDF, DOCX, XLSX, CSV, JSON, XML, YAML, Parquet, Avro), including those inside archives and emails, for PII, credentials, financial data, and PHI
- Scans databases (PostgreSQL, MySQL, MongoDB, SQLite) with schema introspection and sampling
- Scans network captures (PCAP/PCAPNG, IPv4 and IPv6) with protocol parsing, TCP reassembly, and DNS exfiltration detection
- Confidence scoring pipeline: regex match, checksum validation (Luhn, Mod-97, Mod-11), context keyword proximity, entity co-occurrence
- Maps findings to compliance frameworks (HIPAA, PCI-DSS, GDPR, CCPA, GLBA)
- Reports in console (Rich tables), JSON, SARIF 2.1.0, or CSV, with detected values redacted by default

## Quick Start

```bash
curl -fsSL https://angelamos.com/dlp-scan/install.sh | bash

echo "SSN: 456-78-9012" > sample.txt
dlp-scan file sample.txt
```

The terminal you installed from may not find `dlp-scan` yet. Open a new one, or run the `export PATH=...` line that the installer prints, before `dlp-scan`.

In a clone of this repository, `./install.sh` installs the version you have. You need no Python for either, because `uv` brings its own, and the installer fetches `uv` if you have none. A `uv` older than 0.9.0 has no finished Python 3.14, so the installer leaves it as it is and works with a current one of its own.

Two systems need more, because a package has no finished build for them. On an Intel Mac, `uv` compiles `cryptography`, which takes a C compiler and OpenSSL, as [its installation notes](https://cryptography.io/en/latest/installation/#building-cryptography-on-macos) describe. On Alpine Linux for ARM, it compiles PyMuPDF.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Usage

| Command | What it does |
|---|---|
| `dlp-scan file ./data/employees/` | scans a directory |
| `dlp-scan file ./report.pdf -f json` | scans a file and prints JSON |
| `dlp-scan db postgres://user:pass@host/db` | scans PostgreSQL |
| `dlp-scan db sqlite:///path/to/local.db` | scans SQLite |
| `dlp-scan network capture.pcap` | scans network traffic |
| `dlp-scan file ./data -f sarif -o results.sarif` | writes SARIF for CI/CD |
| `dlp-scan report convert results.json -f csv` | converts a report |
| `dlp-scan report summary results.json` | sums a report up |

A scan exits with 0 if everything was read and with 1 if a file, table or network flow was not. Each of those is listed with the reason on stderr and in the report: below the table on the console, under `scan_metadata.errors` in JSON, and under `invocations` in SARIF. Findings from everything else are still reported.

Scanning a folder reads the file types listed under `include_extensions` in the config and skips what matches `exclude_patterns`. The file or folder that you name on the command line is read even if a pattern matches it. A named file of an unknown type is read as text, or reported as an error if it is binary.

Emails (EML and Outlook MSG) are read with their attachments. The text of a message can be stored as plain text, as HTML, and in MSG files also as RTF. All of these are scanned, and a value that is in more than one of them is reported once.

`report convert` and `report summary` read the JSON reports of this scanner and refuse any other file, because without findings it would look like a clean scan.

### Database URIs

| Database | URI |
|----------|-----|
| PostgreSQL | `postgres://user:pass@host:5432/db` |
| MySQL, MariaDB | `mysql://user:pass@host:3306/db` |
| MongoDB | `mongodb://user:pass@host:27017/db` |
| SQLite | `sqlite:///path/to/file.db`, always as an absolute path |

Special characters have to be percent-encoded in every part of a URI (the password `p@ss/word` becomes `p%40ss%2Fword`). Reports and logs show the host and the database, never the password.

A password on the command line is visible in the process list and the shell history. For PostgreSQL, you can leave it out of the URI and set `PGPASSWORD` or use a `~/.pgpass` file instead.

Nothing in the database is changed. Give the scanner an account that can read every table. PostgreSQL tables that it cannot read are listed as errors, but MySQL does not even list the tables that an account has no privileges for, so nothing can tell you about those.

### Global Options

```
--config, -c    Path to YAML config file (default: .dlp-scanner.yml if there is one)
--verbose, -v   Enable debug logging
--version       Show version
```

### Output Formats

| Format | Flag | Use Case |
|--------|------|----------|
| Console | `-f console` | Interactive review with Rich tables |
| JSON | `-f json` | Structured analysis and archival |
| SARIF | `-f sarif` | GitHub code scanning, CI/CD integration |
| CSV | `-f csv` | Compliance team export, spreadsheet import |

Every format says where a finding is: the line and column of a text file, the line of a CSV file, the page of a PDF, the sheet of a workbook, the table and column of a database, or the two ends of a network flow in the direction the data went.

In a CSV report, text that a spreadsheet would run as a formula starts with a single quote. File names and snippets come from the scanned data, and someone could have put `=cmd|...` there.

## Stack

**Language:** Python 3.12+

**CLI:** Typer 0.15+ with Rich integration

**Detection:** Regex + checksum validators + Shannon entropy + context keyword scoring

**File Formats:** PyMuPDF, python-docx, openpyxl, xlrd, defusedxml, pyarrow, fastavro, extract-msg

**Databases:** asyncpg (PostgreSQL), aiomysql (MySQL), pymongo async (MongoDB), aiosqlite (SQLite)

**Network:** dpkt (PCAP parsing), TCP reassembly, DPI protocol identification, DNS exfiltration heuristics

**Config:** Pydantic 2.10+ models with YAML config loading (ruamel.yaml)

**Quality:** ruff, mypy (strict), yang, pytest + hypothesis, structlog

## Configuration

Copy `.dlp-scanner.yml` to the directory you run scans from and customize it. It is loaded from the working directory, or else from your home directory, and `-c` names a different file. Options on the command line win over the file. An unknown setting is an error, so a typo does not go unnoticed.

Key settings:

```yaml
scan:
  database:
    exclude_tables: ["hr.notes"]  # PostgreSQL tables outside "public" are schema.table

detection:
  min_confidence: 0.20            # minimum score to report
  severity_threshold: "low"       # low, medium, high, critical
  enable_rules: ["*"]             # glob patterns for rule IDs
  allowlists:
    values: ["123-45-6789"]       # suppress known test values, also written as 123456789
    domains: ["example.com"]      # suppress email addresses at a domain and below it

compliance:
  frameworks: ["HIPAA", "GDPR"]   # tag findings with these frameworks only

output:
  format: "console"               # console, json, sarif, csv
  redaction_style: "partial"      # partial, full, none

logging:
  level: "WARNING"                # default: INFO for console reports, WARNING for others
```

| Redaction style | What a report shows for the SSN in `ssn: 456-78-9012 \| pin: 4821` |
|-----------------|-------------------------------------------------------------------|
| `partial` | `ssn: *******9012 \| pin: ****` |
| `full` | `[REDACTED]` |
| `none` | `ssn: 456-78-9012 \| pin: 4821` (for debugging only) |

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | DLP theory and real-world breaches |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |

## License

[AGPLv3](https://www.gnu.org/licenses/agpl-3.0)
