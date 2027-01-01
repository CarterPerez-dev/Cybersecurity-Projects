# 00-OVERVIEW.md

# DLP Scanner

## What This Is

A command-line Data Loss Prevention scanner that detects sensitive data across three surfaces: files (PDF, DOCX, XLSX, CSV, JSON, XML, YAML, Parquet, Avro, archives, emails), databases (PostgreSQL, MySQL, MongoDB, SQLite), and network captures (PCAP/PCAPNG with protocol parsing and TCP reassembly). It uses a confidence scoring pipeline combining regex matching, checksum validation (Luhn for credit cards, Mod-97 for IBANs, Mod-11 for NHS numbers), and keyword proximity analysis. Shannon entropy finds encrypted data in network streams. Findings are classified by severity and mapped to compliance frameworks (HIPAA, PCI-DSS, GDPR, CCPA, GLBA). Output supports console Rich tables, JSON, SARIF 2.1.0 for CI/CD, and CSV for compliance teams.

## Why This Matters

Data breaches involving PII exposure keep appearing because organizations cannot find sensitive data they do not know exists. The 2017 Equifax breach exposed the data of 147 million people, including 145.5 million SSNs, from an unpatched Apache Struts application, but the underlying problem was that SSNs were stored in plaintext across multiple database tables without anyone tracking where that data lived. In 2019, Capital One lost the data of about 106 million credit card customers and applicants from S3 because a misconfigured WAF allowed server-side request forgery. It is the bank's practice to [replace SSNs and account numbers with tokens](https://www.capitalone.com/about/newsroom/capital-one-announces-data-security-incident/), but about 140,000 SSNs and 80,000 bank account numbers were stolen anyway. The Marriott breach (2018) exposed [339 million guest records](https://www.ftc.gov/news-events/news/press-releases/2024/10/ftc-takes-action-against-marriott-starwood-over-multiple-data-breaches), including 5.25 million unencrypted passport numbers. The attackers had been in Starwood's network since 2014, two years before Marriott bought the company, and nobody noticed until 2018.

These are not failure-of-firewall problems. They are failure-of-visibility problems. DLP tools exist to answer "where is our sensitive data?" before attackers answer it for you. Commercial solutions (Symantec DLP, Microsoft Purview, Netskope) are priced and built for whole companies, but the core detection logic is straightforward: pattern matching with validation, context analysis to reduce false positives, and compliance framework mapping to prioritize remediation.

This project builds a DLP engine from scratch, teaching you the same detection techniques that power production systems.

**Real world scenarios where this applies:**
- Security engineers scanning file shares before a cloud migration to find PII that needs encryption
- Compliance teams auditing database tables for HIPAA-regulated PHI that should not be in plaintext
- SOC analysts inspecting PCAP captures for credentials or PII transmitted in the clear
- DevOps teams running DLP checks in CI/CD pipelines to catch secrets before they reach production
- Incident responders determining what sensitive data was accessible from a compromised network segment

## What You'll Learn

**Security Concepts:**
- Data classification tiers and how PII, PHI, PCI, and credential data map to regulatory requirements
- Confidence scoring: why regex alone produces false positives and how checksum validation, context keywords, and entity co-occurrence reduce them
- Compliance framework mapping: HIPAA's 18 identifiers, PCI-DSS cardholder data, GDPR personal data categories, CCPA consumer information
- Network DLP: detecting sensitive data in transit, DNS exfiltration via high-entropy subdomain labels, base64-encoded payloads in HTTP bodies
- Redaction strategies: why you never store the raw matched content in findings

**Technical Skills:**
- Building a multi-format text extraction pipeline that handles 14+ file formats through a unified Protocol interface
- Database schema introspection across 4 database engines with statistical sampling (TABLESAMPLE BERNOULLI, $sample aggregation)
- TCP stream reassembly from raw packets using sequence-number ordering and bidirectional flow key normalization
- Confidence scoring pipeline: base scores, checksum boosts, context keyword proximity windows, entity co-occurrence
- SARIF 2.1.0 output for GitHub code scanning integration

**Tools and Techniques:**
- Typer CLI with Annotated-style parameters and global option propagation through Click context
- Pydantic 2.x for configuration validation with YAML loading
- structlog with stdlib integration for structured JSON logging
- asyncpg, aiomysql, pymongo async, aiosqlite for async database access
- dpkt for fast PCAP parsing (about ten times as fast as Scapy)
- pytest with hypothesis for property-based testing of detection rules

## Prerequisites

**Required knowledge:**
- Python fundamentals: dataclasses, type hints, list comprehensions, context managers
- Basic networking: TCP/IP, ports, packets, what PCAP files contain
- Basic SQL: SELECT, WHERE, table schemas, column types
- Security basics: what PII is, why SSNs and credit card numbers need protection, what compliance frameworks exist

**Tools you'll need:**
- Python 3.12+ (older versions have no `Path.walk`)
- uv package manager, 0.9.0 or newer (install: `curl -LsSf https://astral.sh/uv/install.sh | sh`). It brings the Python named in `.python-version`, the newest one that the pyarrow in `uv.lock` has a finished build for. uv before 0.9.0 has no finished release of that Python
- A terminal with UTF-8 support (for Rich console output)

**Helpful but not required:**
- Experience with regex and pattern matching
- Familiarity with dpkt or Scapy for packet analysis
- Knowledge of database URIs and connection strings
- Understanding of SARIF format for CI/CD security tooling

## Quick Start

```bash
bash install.sh

mkdir data
echo "SSN: 456-78-9012" > data/people.txt

dlp-scan file ./data
dlp-scan file ./data -f json -o results.json
dlp-scan report summary results.json
```

The terminal you installed from may not find `dlp-scan` yet. Open a new one, or run the `export PATH=...` line that the installer prints, before `dlp-scan`.

A database is scanned the same way: `dlp-scan db sqlite:///path/to/database.db`.
