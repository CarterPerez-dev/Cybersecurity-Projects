<!-- ©AngelaMos | 2026 -->
<!-- 00-OVERVIEW.md -->

# Nadezhda: Overview

## What This Is

A security news and CVE intelligence engine written in Go. You point it at a set of RSS feeds, and it fetches them politely, clusters the same story as it appears across different outlets, extracts every CVE mentioned, enriches each one with authoritative exploit intelligence, ranks the whole set by real world significance, and hands you a browsable dossier in your terminal. It ships as a single static binary with a local SQLite store, and it needs no API key to do any of this.

The point of the project is to understand, by building it, how you turn a firehose of security headlines into a ranked signal. You get a working aggregator you can run against real feeds, a keyless enrichment pipeline seeded from the same authoritative sources a SOC would use, and a codebase small enough to read in an afternoon.

## Why This Matters

There is more security news published every day than any person can read, and almost all of it is noise relative to the one story that matters to you right now. The hard problem is not gathering headlines. It is deciding which three of the four hundred you should act on before lunch.

The signal is usually some combination of the same factors. A vulnerability that many outlets picked up in the same few hours is trending for a reason. A CVE that CISA just added to its Known Exploited Vulnerabilities catalog is being used against real targets today. A flaw with a high EPSS score is one the rest of the world is about to start exploiting. Nadezhda exists to compute that combination for you and sort by it.

The cost of missing the signal is not hypothetical.

- **Log4Shell, December 2021.** CVE-2021-44228, a remote code execution flaw in Apache Log4j 2, went from a tweet with a link to exploit code to every security outlet on earth within hours. Its CVSS base score is a perfect 10.0, it landed on the CISA KEV catalog almost immediately, and its EPSS score climbed from 0.16 on 11 December to 0.92 on 17 December. A tool that ranks by cross outlet velocity plus KEV plus EPSS would have floated it to the top of the list on the first scrape, which is exactly the behavior this project is built to produce.
- **The Equifax breach, 2017.** Attackers walked in through a known Apache Struts vulnerability, CVE-2017-5638, that had a patch available for months. The information needed to prioritize that patch existed in public feeds the whole time. Equifax even rated the flaw critical and ordered the patch within 48 hours, but the notice went to an outdated mailing list and a scan missed the server. The failure was one of follow-through, not of intelligence.
- **MOVEit, 2023.** The Cl0p group mass exploited CVE-2023-34362 in the MOVEit Transfer product and hit more than 2,700 organizations. The theft began four days before the advisory, and then the advisory, the outlet coverage, and the KEV listing all arrived within three days. Velocity was the tell for everyone who still had to check whether they had been hit.

**Real world scenarios where this applies:**
- **Threat intelligence triage.** An analyst runs one scrape each morning and reads the top of a ranked dossier instead of forty browser tabs.
- **Content and research.** A writer or educator finds the cluster every outlet is covering, sees the CVEs and the exploit signals behind it, and turns it into a post or a lesson.
- **Personal situational awareness.** An engineer keeps a watchlist of the vendors and products they run, and gets alerted when a KEV listed flaw in one of them starts trending.

## What You'll Learn

This project teaches how a real aggregation and prioritization pipeline is built. By building it yourself, you will understand:

**Security concepts:**
- **The CVE intelligence stack.** How CVSS, CWE, the CVE Program record, the CISA KEV catalog, and FIRST EPSS each answer a different question about a vulnerability, and how to combine them without an API key.
- **Why KEV and EPSS beat CVSS alone.** A CVSS 9.8 that nobody is exploiting is less urgent than a CVSS 6.5 that is on the KEV catalog. The project encodes that judgment in its ranking.
- **Cross source clustering as a signal.** Why the same story appearing across many outlets quickly is itself the most useful thing you can measure, and how to measure it.
- **Polite automated retrieval.** Conditional requests, per host rate limiting, and where robots.txt does and does not apply.

**Technical skills:**
- **Concurrent, fail soft ingestion.** Fetching many feeds in parallel where one broken feed never aborts the run.
- **Deterministic ranking.** Building a scoring model whose output is a fixed function of its inputs, so the same corpus always sorts the same way and can be tested against golden order.
- **A single static binary with an embedded database.** Using pure Go SQLite so there is no CGO, no external database, and no runtime dependency.
- **A decoupled daemon.** Designing a scheduler that knows nothing about the work it runs, so it can be unit tested with a fake clock.

**Tools and techniques:**
- **`gofeed`** for RSS and Atom parsing, and the tokenizer of **`golang.org/x/net/html`** for turning the HTML inside a feed item into plain text.
- **`modernc.org/sqlite`**, a cgo free SQLite, in WAL mode so a reader and a writer coexist.
- **`bubbletea`** and **`lipgloss`** for the terminal UI.
- **Ollama** for a local, keyless language model, with OpenAI, Gemini, and Anthropic available as opt in alternatives.

## Prerequisites

You do not need prior threat intelligence experience. You do need some comfort with the following.

**Required knowledge:**
- **Go basics.** Structs, interfaces, goroutines, and errors. If you can read a `for` loop over a channel you can read this code.
- **SQL at a beginner level.** The store is plain SQLite with a handful of tables and hand written queries.
- **What a CVE is.** That CVE-2021-44228 names one vulnerability, that CVSS scores its severity, and that a patch usually exists. The rest is explained in [01-CONCEPTS.md](./01-CONCEPTS.md).

**Tools you'll need:**
- **A Go toolchain**, 1.26 or newer, if you build the code yourself. When `install.sh` has to build from source and finds no Go, one older than 1.21, or one whose build fails, it downloads one for that build, verifies its checksum, and deletes it afterwards. A Go from 1.21 to 1.25 downloads 1.26 by itself and keeps it in its module cache.
- **Nothing else to run the core.** No API keys, no database server, no Docker.

**Helpful but not required:**
- **Docker**, only if you want the optional local language model, which runs as an Ollama container.
- A skim of the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and the [FIRST EPSS](https://www.first.org/epss/) documentation.

## Quick Start

```bash
# Install (grabs a prebuilt binary, no Go needed):
curl -fsSL https://angelamos.com/nadezhda/install.sh | bash
# or, with a Go toolchain:
CGO_ENABLED=0 go install github.com/CarterPerez-dev/nadezhda/cmd/nadezhda@latest

# Pull the latest news, cluster it, and enrich every CVE:
nadezhda scrape

# Browse the ranked dossier:
nadezhda tui

# Render a Markdown digest of the top stories:
nadezhda digest --top 20
```

The terminal you installed from may not find `nadezhda` yet. Open a new one, or run the `export PATH=...` line that the installer prints, before `nadezhda scrape`.

Expected output: `scrape` prints a per source table (parsed, new, duplicate, CVE counts), then a line like `191 clusters (13 multi-source, largest 8)`, then the path of the database it wrote to, then an enrichment summary like `enriched 126/126 CVEs (51 KEV, 0 not found)`. `tui` opens a colored, scrollable list where each story shows its rank, its outlets, and its worst CVE. Enter opens the full dossier for the selected cluster, and `?` lists the keys.

None of this needs a config file. The [Configuration section of the README](../README.md#configuration) shows how to write one when you want your own feeds, other ranking weights, or webhook alerts.

## Project Structure

```
security-news-scraper/
├── cmd/nadezhda/          # the CLI: one file per command, plus the shared pipeline seam
├── internal/
│   ├── fetch/             # concurrent, rate-limited, conditional HTTP
│   ├── parse/             # RSS/Atom via gofeed, publish date parsing
│   ├── normalize/         # canonical URLs, HTML and control character stripping, hashing
│   ├── ingest/            # the fan-out orchestrator (fail soft per source)
│   ├── cluster/           # union-find clustering by shared names and shared CVEs
│   ├── cve/               # keyless CVE clients: CVE list, KEV, EPSS
│   ├── enrich/            # enrichment orchestration and the TTL cache
│   ├── rank/              # the deterministic weighted scoring model
│   ├── store/             # SQLite: connection, migrations, typed queries
│   ├── ai/                # the opt-in ideation layer (four providers)
│   ├── setup/             # the in-binary credential wizard, and where the database lives
│   ├── watch/             # the daemon scheduler (pure, injected pipeline)
│   ├── tui/               # the bubbletea browser
│   └── export/            # Markdown and JSON digest renderers
├── testdata/              # captured feeds, API answers, and hand-sorted headlines (drive offline tests)
├── install.sh             # the one-shot installer
└── justfile
```

The single most important thing to understand first is the pipeline in `cmd/nadezhda/pipeline.go` and `scrape.go`. Everything in `internal` exists to feed one function, `ingestAndCluster`, and everything downstream exists to rank and present what it produced.

## Next Steps

1. **Understand the ideas.** Read [01-CONCEPTS.md](./01-CONCEPTS.md) for the CVE intelligence stack, clustering as a signal, and the ranking model, each grounded in a real incident.
2. **See the design.** Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) for the package layout, the keyless enrichment decision, and the data flow from feed to dossier.
3. **Walk the code.** Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) to trace one CVE from a feed item to a ranked, enriched cluster.
4. **Extend it.** Read [04-CHALLENGES.md](./04-CHALLENGES.md) for projects from "add a source" to "cluster ten thousand headlines without comparing every pair".

## Common Issues

**`scrape` shows a source with an error**
```
  theregister: fetch https://www.theregister.com/security/headlines.atom: status 404
```
Solution: one slow or broken feed never aborts a run. The other sources still ingest, the failed one is reported at the bottom, and the next scrape tries it again. A persistent failure usually means the feed URL moved. If the message is `the answer is not a feed`, something else answers at that address now, such as an error message. Check `nadezhda sources`. If the run ends with `Error: every source failed`, look at your own network first.

**`scrape` says that CVE records or EPSS scores wait for the next run**
```
  6 CVE records wait for the next run, 3 lookups failed, last: cve: GET https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/1xxx/CVE-2026-1003.json: status 403
```
Solution: the news is complete, and the store keeps what it already knew about these CVEs. The next `scrape` goes on with them, and `nadezhda enrich` does it right away. The last error says why the lookups fail. If the run gave up on the source, that error is the reason. If it ends with `retry after 15m0s`, the source asks for a break of that length, so give it that time first. If it is the same few CVEs every time and the others arrive, something is wrong with those records. If nothing arrives, the source is down or refuses you, so try again later.

**`tui` says there is nothing to show**
```
no stories in the store yet — run nadezhda scrape
        /home/you/.local/share/nadezhda/nadezhda.db
```
Solution: the TUI reads what is already in the store. Run `nadezhda scrape` once first. Scrape enriches automatically, so there is no separate step. If you did scrape, compare the path with the one `scrape` printed: `--db`, `db_path`, or a `nadezhda.db` in the current directory make a command use a different database.

**`ideate` says AI is not set up, or that it is turned off**
Solution: the AI layer is opt in and off by default. Run `nadezhda ai` to set up a provider (paste one key, or point it at a local Ollama). If the message says that AI is set up but turned off, your config file has `ai.enabled: false`. The aggregator is fully useful with AI disabled.

## Related Projects

If you found this interesting, look at:
- **sbom-generator-vulnerability-matcher**: the other half of the CVE story, matching the vulnerabilities in this feed against the dependencies you actually ship.
- **ja3-ja4-tls-fingerprinting**: the same shape of tool, a keyless intelligence engine over an embedded SQLite store, applied to network fingerprints instead of news.
