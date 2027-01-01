<!-- ©AngelaMos | 2026 -->
<!-- README.md -->

```json
███╗   ██╗ █████╗ ██████╗ ███████╗███████╗██╗  ██╗██████╗  █████╗
████╗  ██║██╔══██╗██╔══██╗██╔════╝╚══███╔╝██║  ██║██╔══██╗██╔══██╗
██╔██╗ ██║███████║██║  ██║█████╗    ███╔╝ ███████║██║  ██║███████║
██║╚██╗██║██╔══██║██║  ██║██╔══╝   ███╔╝  ██╔══██║██║  ██║██╔══██║
██║ ╚████║██║  ██║██████╔╝███████╗███████╗██║  ██║██████╔╝██║  ██║
╚═╝  ╚═══╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚══════╝╚═╝  ╚═╝╚═════╝ ╚═╝  ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2339-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/security-news-scraper)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev)
[![Keyless](https://img.shields.io/badge/enrichment-keyless-4B7BEC?style=flat)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
[![Single static binary](https://img.shields.io/badge/binary-single%20static-6d4aff?style=flat)](https://pkg.go.dev/modernc.org/sqlite)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)

> A keyless security-news and CVE intelligence engine in Go. Point it at a set of RSS and Atom feeds and it fetches them politely, clusters the same story as it breaks across outlets, extracts every CVE it mentions, enriches each one with authoritative exploit intelligence, ranks the whole set by what actually matters, and hands you a browsable dossier in your terminal. It ships as a single static binary over a local SQLite store, needs no API key to do any of it, and treats the news as the product with the CVE data as the intelligence that sharpens it.

<p align="center">
    <img src="assets/tui.png" alt="The nadezhda terminal UI: a ranked, color-coded dossier of security news, with per-story scores, source dots, and CVE severity" width="100%">
</p>

## Why aggregate security news

There is more security news published every day than any person can read, and almost all of it is noise relative to the one story that matters to you right now. The hard problem is not gathering headlines. It is deciding which three of the four hundred you should act on before lunch.

The signal is usually some combination of the same few factors. A vulnerability that many outlets picked up in the same few hours is trending for a reason. A CVE that CISA just added to its Known Exploited Vulnerabilities catalog is being used against real targets today. A flaw with a high EPSS score is one the rest of the world is about to start exploiting. Nadezhda computes that combination and sorts by it, so a CVSS 6.5 that is on the KEV catalog can outrank a CVSS 9.8 that nobody has touched.

The cost of missing that signal is not hypothetical. Log4Shell went from a tweet with a link to exploit code to every security outlet on earth within hours and landed on the KEV catalog almost immediately; a tool that ranks by cross-outlet velocity plus KEV plus EPSS floats it to the top of the first scrape. Equifax fell to a known Apache Struts flaw two months after the patch. It had rated the flaw critical and ordered the patch within 48 hours, but the notice went to an outdated mailing list and a scan missed the server, so the failure was one of follow-through, not of information. MOVEit was already being mass-exploited when the advisory came out on 31 May 2023, and the coverage and the KEV listing followed within two days. Velocity was the tell for everyone who still had to check whether they had been hit.

## What it is

This is not a stub. It ingests real feeds, enriches real CVEs from keyless authoritative sources, clusters and ranks real coverage, and surfaces it four ways. Every capability below is exercised by unit tests, offline fixture-driven tests, and a live run against the real feeds.

**Ingestion**
- Seven seeded RSS/Atom feeds (Krebs on Security, The Hacker News, BleepingComputer, SecurityWeek, Dark Reading, The Register, CISA), fetched concurrently through a per-host rate limiter with an honest User-Agent
- Conditional GET: an unchanged feed answers `304 Not Modified` and costs almost nothing, and a retry honors `Retry-After` and never retries a timeout or a cancellation
- Fail-soft by construction: one broken feed is reported at the end and never aborts the run. A run in which every feed failed exits with an error, so a cron job notices that no news arrives
- Every article is stored once per canonical URL, enforced by the database, and a feed is read up to its newest 1,000 items

**Enrichment without a key**
- CVE core from the CVE Program's cvelistV5 records: a CVSS score resolved by a fixed version precedence (v4.0, then v3.1, then v3.0, then v2.0) read across both the vendor and the CISA-ADP containers, plus CWE and description
- CISA KEV membership, checked for every stored CVE on every run, with the `knownRansomwareCampaignUse` string mapped explicitly to a real ransomware signal rather than treated as a boolean
- FIRST EPSS probability and percentile, parsed from the quoted strings the API actually returns so the score never silently reads as zero
- A TTL cache for CVE records and EPSS scores, with a shorter TTL for a CVE that has none yet, so it is not asked for again on every run
- A failed lookup erases nothing, and the CVE goes to the end of the queue, so a record that never arrives does not hold up the others for long. When the CVE List asks for a break of up to a minute, the run waits and goes on. For each source, it prints how many CVEs still wait, how many lookups failed, and the last error
- An answer with status 200 that holds an error message instead of the data counts as a failure too, for a feed as well as for a CVE source

**Clustering and ranking**
- Connected-components (union-find) clustering inside a time window: two items join when the CVEs they share are more than half of what each of them names, or when they come from different outlets and their headlines tell the same story. As a rule, that takes a name that both have, such as Voya or T-Mobile, and one more everyday word that is not part of that name. A name that is always in the news, such as Microsoft, needs four more words, and a country is not enough
- Measured on 216 headlines of December 2026 that were sorted by hand: it recognizes 21 of the 28 stories that ran in several outlets, finds 40 of the 55 pairs of headlines about them, and joins no unrelated headlines. The 33 pairs that it joins although they tell different stories all belong to one running topic, the attacks on a flaw in IIS
- A pure, deterministic, news-first weighted score: recency, cross-outlet velocity, source trust, and a keyword watchlist carry 70 percent of the weight, with KEV, CVSS, and EPSS as the supporting 30, so the same corpus always sorts the same way and is pinned by golden-order tests

**Surfaces**
- A colorful bubbletea terminal UI: a ranked list of dossiers with severity-reactive rows and KEV chips, a scrollable detail view with every outlet link and the full CVE card, `o` to open a story in your browser, and `?` for the keys and colors
- A Markdown or JSON digest of the top-ranked clusters, for feeding a newsletter, a report, or another tool
- A single-CVE lookup that shows the enriched record and every stored story that mentions it

**Content ideation, optional AI, off by default**
- Turn ranked clusters into summaries and content angles through one `Provider` interface: a local Qwen model via Ollama (keyless default), or Claude, OpenAI, or Gemini behind a single pasted key
- `--provider` and `--model` choose another provider or model for one run, and a note stays with its story when later scrapes regroup the news
- A re-runnable in-binary setup wizard writes keys to a `0600` credentials file behind a name allowlist, read from the environment and never logged

**Watch daemon, optional**
- A long-lived scheduler that re-ingests on a timer and posts new, high-signal stories to Slack, Discord, or any JSON webhook
- New is measured on fetch time, not publish time, so a backfilled advisory fetched today still alerts. A story is sent once, however many outlets pick it up, and once more if CISA later lists one of its CVEs as exploited
- An alert the webhook does not accept is kept and sent again in the next cycle, until its story is older than `cluster.lookback_hours`; the daemon shuts down cleanly on Ctrl-C or SIGTERM and never crashes on a transient feed or network error

## Quick Start

```bash
curl -fsSL https://angelamos.com/nadezhda/install.sh | bash
```

This installs a prebuilt binary for your platform to `~/.local/bin` (no Go toolchain needed) and adds that directory to your `PATH`. If the terminal you ran it in cannot see the change yet, the installer prints the line that fixes it; a new terminal needs nothing. Then pull the news and browse it:

| Command | What it does |
|---|---|
| `nadezhda scrape` | pulls every enabled feed, clusters, and enriches the CVEs |
| `nadezhda tui` | browses the ranked dossier (`?` for keys, `o` opens a story) |
| `nadezhda list --keyword "50%"` | finds literal text in titles and summaries, including `%` and `_` |
| `nadezhda digest --top 20` | renders a ranked Markdown digest (or `--format json`) |
| `nadezhda cve CVE-YYYY-NNNN` | shows one CVE from your stored news, enriched, and its stories |

The default flow is `scrape` then `tui`; scrape already runs enrichment best-effort, so there is nothing else to wire up. A scrape prints a per-source table and a short summary. This is the first one on December 26, 2026:

```
SOURCE             STATUS   PARSED   NEW   DUP   CVE   ERR
krebs              ok       10       10    0     8     0
thehackernews      ok       50       50    0     5     0
bleepingcomputer   ok       15       15    0     0     0
securityweek       ok       10       10    0     0     0
darkreading        ok       50       50    0     1     0
theregister        ok       50       50    0     25    0
cisa               ok       30       30    0     104   0

215 new, 0 duplicate, 143 CVE refs across 7 sources (0 failed)
191 clusters (13 multi-source, largest 8)
stored in /home/you/.local/share/nadezhda/nadezhda.db
enriched 126/126 CVEs (51 KEV, 0 not found)
```

And this is a story in the digest of that day, which three outlets told under three different headlines:

```
## 4. Apply mitigations now for this unpatched Windows SMB bug
score 0.43 | 3 outlet(s): bleepingcomputer, thehackernews, theregister
- CVE-2026-126983 (CVSS 7.4, EPSS 0.01)
https://www.theregister.com/security/2026/12/24/apply-mitigations-now-for-this-unpatched-windows-smb-bug/5318418
```

Two layers are optional:

| Command | What it does |
|---|---|
| `nadezhda ai` | sets up AI ideation: paste one key, or point at a local Ollama |
| `nadezhda watch --interval 1h` | scrapes on a timer; alerts need a webhook, see Configuration |

Prefer the Go toolchain? `CGO_ENABLED=0 go install github.com/CarterPerez-dev/nadezhda/cmd/nadezhda@latest` works too, and puts it into `$(go env GOPATH)/bin`, which has to be on your `PATH`. `just build` builds from a checkout. Building from source needs Go 1.26 or newer. From version 1.21 on, an older Go fetches it by itself. Alpine and the official `golang` Docker images switch that off, and `go env GOTOOLCHAIN` says `local` there. In that case, build with `GOTOOLCHAIN=auto just build`.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see every recipe.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Configuration

Nadezhda runs without a config file. To change something, write a `config.yaml` with only the keys you want to change:

```yaml
watchlist: [fortinet, citrix, exchange server]

watch:
  webhook_url: https://hooks.slack.com/services/your/webhook/path
  notify_min_score: 0.45

rank:
  weights:
    kev: 0.25
```

Then pass it to any command:

```bash
nadezhda watch --config config.yaml
```

| Key | Default | What it does |
|-----|---------|--------------|
| `watch.webhook_url` | not set | Where `watch` sends alerts: a Slack or Discord webhook, or any endpoint that accepts a JSON POST. Without it, `watch` only counts notable stories in its log |
| `watch.notify_min_score` | `0.5` | A story with at least this score alerts |
| `watch.notify_on_kev` | `true` | A story with a KEV-listed CVE alerts whatever its score |
| `watch.notify_max_items` | `10` | Alerts per cycle; the others wait for the next one |
| `watchlist` | empty | Vendors, products, or CVE IDs that raise a story's score. A term matches from the start of a word: `sap` finds SAP but not WhatsApp, and `forti` also finds FortiOS |
| `rank.weights` | news first | The weight of `recency`, `velocity`, `source`, `keyword`, `kev`, `cvss`, and `epss` |
| `cluster.title_match_threshold` | `5` | How many points the headlines of two outlets must share to count as one story. A name counts 4 and an everyday word 1, and [`learn/01-CONCEPTS.md`](learn/01-CONCEPTS.md#when-two-headlines-tell-one-story) has the whole rule. Raise it if unrelated stories end up together, lower it if one story shows up twice |
| `cluster.lookback_hours` | `168` | The digest, the TUI, and alerts cover articles published or first fetched in this many hours. An alert that still waits after that expires, and the log says so |
| `enrich.cache_ttl_hours` | `24` | The age at which a CVE record or an EPSS score is fetched again |
| `ai.<provider>.model` | one per provider | The model that `ideate` asks, for `qwen`, `openai`, `anthropic`, or `gemini` |
| `ai.qwen.base_url` | `http://localhost:39847/v1` | Where Ollama answers; `nadezhda ai` finds and saves it |
| `sources_path` | the seven built-in feeds | Your own feed list, in the format of [`internal/source/sources.yaml`](internal/source/sources.yaml). Choose feeds in English, because the clustering tells names from everyday words by an English list |
| `db_path` | see below | The SQLite database |

[`internal/config/config.go`](internal/config/config.go) has every key and its default. A key it does not know is an error, and so is a config file or a feed list that does not exist.

When a setting comes from more than one place, a flag wins over an exported shell variable, which wins over the config file, which wins over what `nadezhda ai` saved.

Two shell variables move the local model. `OLLAMA_HOST_PORT` is the port of the Ollama container on your machine. Export it, so that `just ollama-up` and `nadezhda ai` use the same one. `NADEZHDA_QWEN_BASE_URL` overrides `ai.qwen.base_url` with any address, such as an Ollama on another machine.

The database is `nadezhda/nadezhda.db` in `$XDG_DATA_HOME`, or in `~/.local/share` if that is not set, so the stories are the same whichever directory you run from. If the current directory has a `nadezhda.db`, that one is used instead. `--db` and `db_path` name another file. A service that runs without `$HOME` needs one of these two or `$XDG_DATA_HOME`.

## Learn

This project ships a full teaching track. Read it in order, or jump to what you need.

| Doc | What it covers |
|-----|----------------|
| [`learn/00-OVERVIEW.md`](learn/00-OVERVIEW.md) | What the tool is, prerequisites, the project layout, and a quick tour |
| [`learn/01-CONCEPTS.md`](learn/01-CONCEPTS.md) | The CVE intelligence stack, clustering as a velocity signal, and the ranking model, grounded in real incidents |
| [`learn/02-ARCHITECTURE.md`](learn/02-ARCHITECTURE.md) | The pipeline, the package map, the data model, and the design decisions |
| [`learn/03-IMPLEMENTATION.md`](learn/03-IMPLEMENTATION.md) | A code walkthrough from a feed item to a ranked, enriched cluster |
| [`learn/04-CHALLENGES.md`](learn/04-CHALLENGES.md) | Extension ideas, from adding a source to clustering ten thousand headlines |

## Architecture

One Go module, no service boundary, no message queue, and no external database. The `scrape` command runs the whole left-to-right flow once; the `watch` daemon runs it on a timer. Everything in `internal` exists to feed one function, `ingestAndCluster`, and everything downstream exists to rank and present what it produced.

```
        sources.yaml (embedded default, or sources_path in config.yaml)
                        │
                        ▼
   ┌──────────────────────────────────────────────┐
   │  fetch     N workers, per-host rate limit,    │  internal/fetch
   │            conditional GET (ETag / 304)       │
   └───────────────────────┬──────────────────────┘
                           │  raw feed bytes
                           ▼
   ┌──────────────────────────────────────────────┐
   │  parse → normalize → ingest                   │  parse / normalize / ingest
   │  RSS/Atom, canonical URL, dedup, fail-soft    │
   └───────────────────────┬──────────────────────┘
             CVE regex      │      union-find
                 ┌──────────┴──────────┐
                 ▼                     ▼
   ┌──────────────────────────────────────────────┐
   │  enrich    CVE list / KEV / EPSS, cached,     │  enrich / cve
   │            keyless                            │
   └───────────────────────┬──────────────────────┘
                           ▼
   ┌──────────────────────────────────────────────┐
   │  rank      deterministic, news-first score    │  internal/rank
   └───────────────────────┬──────────────────────┘
              ┌────────────┼────────────┬───────────┐
              ▼            ▼            ▼           ▼
           digest         tui         ideate      watch
          (export)     (browse)       (AI)       (daemon)
```

**Design decisions:** the store is `modernc.org/sqlite`, a pure-Go SQLite with no CGO, so the four-platform release binaries fall out of one build and the core needs no database server. Enrichment folds into `scrape` because its sources need no key. It runs last and under a timeout, so a slow or refused CVE lookup never costs you the news, and the next run goes on with the CVEs that are still missing. The `watch` daemon is a pure scheduler that imports nothing from the store or the pipeline; the concrete work is injected as a closure, so the loop, the graceful shutdown, and the fail-soft behavior are all unit-tested with a fake clock and no network. Alerts go by fetch time, not publish time, so an advisory published last week but fetched today is new to you, and each alert stays in the store until the webhook has accepted it or its story is older than the lookback.

## Build and Test

| Command | What it does |
|---|---|
| `just build` | builds `./nadezhda`, as `CGO_ENABLED=0 go build -o nadezhda ./cmd/nadezhda` does |
| `just test` | `go test ./...` (19 packages) |
| `just ollama-up` | starts the local Qwen runtime in Docker (optional AI) |

Ranking is a pure function pinned to golden-order tests: fixed inputs produce one exact ordering. Clustering is measured against two weeks of real headlines in [`testdata/headlines`](testdata/headlines/december-2026.yaml), each filed by hand under the story it tells. The test fails if two unrelated headlines share a cluster or if fewer stories are recognized, and `go test -v -run TwoWeeks ./internal/cluster` prints the numbers above and the pairs it misses. The keyless CVE client is pinned to a known-answer fixture, Log4Shell (CVE-2021-44228): the CVSS 10.0 score is read out of the CISA-ADP container because the vendor container holds only a placeholder, the weakness resolves to CWE-502, it is KEV-listed, and its EPSS score sits near the top of the scale. The `knownRansomwareCampaignUse` string mapping and the quoted-string EPSS parsing each have a regression test, because both fields are strings where you would expect a boolean and a number. The watch scheduler is tested with a fake ticker a test drives by hand, so its behavior is verified with no clock, no network, and no database.

## Project Structure

```
security-news-scraper/
├── cmd/nadezhda/          # the CLI: one file per command + the shared pipeline seam
│   ├── scrape.go          # the whole tool in miniature: runScrape
│   ├── pipeline.go        # ingestAndCluster, the seam shared by scrape and watch
│   ├── tui.go             # digest.go ideate.go watch.go cve.go list.go sources.go ai.go
│   └── main.go            # root.go, the cobra command tree
├── internal/
│   ├── fetch/             # concurrent, rate-limited, conditional HTTP (+ an unused robots gate)
│   ├── parse/             # RSS/Atom via gofeed, publish date parsing
│   ├── normalize/         # canonical URLs, HTML and control character stripping, hashing
│   ├── ingest/            # the fan-out orchestrator, fail-soft per source
│   ├── cluster/           # union-find clustering by shared names and shared CVEs
│   ├── cve/               # keyless clients: cvelistV5, CISA KEV, FIRST EPSS
│   ├── enrich/            # enrichment orchestration and the TTL cache
│   ├── rank/              # the pure, deterministic weighted score
│   ├── store/             # SQLite: connection, migrations, and every typed query
│   ├── ai/                # the opt-in ideation layer, four providers behind one interface
│   ├── setup/             # the in-binary credential wizard, and where the database lives
│   ├── watch/             # the daemon scheduler, decoupled from the work it runs
│   ├── tui/               # the bubbletea terminal browser
│   ├── export/            # the Markdown and JSON digest renderers
│   ├── source/            # the source registry and the embedded sources.yaml
│   ├── config/            # every tunable, with defaults and validation
│   └── version/           # the ldflags-injected version string
├── testdata/              # captured feeds, API answers, and hand-sorted headlines for the offline tests
├── install.sh             # the one-shot curl-able installer
├── install_test.go        # runs the installer in a temporary home directory
├── learn/                 # the teaching track (public)
├── justfile               # every recipe
└── justfile_test.go       # checks that the recipes pass their arguments on unchanged
```

## License

[AGPL 3.0](LICENSE).
