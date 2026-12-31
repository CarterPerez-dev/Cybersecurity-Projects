# Binary Analysis Tool: Architecture

This module covers the system design of AXUMORTEM: how the pass-based pipeline works, how components interact, and the reasoning behind each design decision.

## High-Level Architecture

```
                         ┌─────────────────────────────────────┐
                         │            Nginx (port 22784)       │
                         │    static files + reverse proxy     │
                         └──────────────┬──────────────────────┘
                                        │
                           ┌────────────┴────────────┐
                           │                         │
                      GET /index.html           POST /api/*
                      GET /assets/*             GET /api/*
                           │                         │
                           v                         v
                  ┌─────────────────┐     ┌─────────────────────┐
                  │  React Frontend │     │  Axum Backend (:3000)│
                  │  (static build) │     │                     │
                  └─────────────────┘     │  ┌───────────────┐  │
                                          │  │ Upload Route  │  │
                                          │  └───────┬───────┘  │
                                          │          │          │
                                          │  ┌───────v───────┐  │
                                          │  │AnalysisEngine │  │
                                          │  │ (own process) │  │
                                          │  └───────┬───────┘  │
                                          │          │          │
                                          │  ┌───────v───────┐  │
                                          │  │  PostgreSQL   │  │
                                          │  │  (port 5432)  │  │
                                          │  └───────────────┘  │
                                          └─────────────────────┘
```

The frontend is a static React build served by Nginx. All API requests proxy through Nginx to the Axum backend on port 3000. The analysis engine runs in a separate process for each upload, which keeps CPU-intensive work away from the async runtime and hostile files away from the server. Results persist to PostgreSQL so repeated uploads of the same binary return cached results instantly.

## Component Breakdown

### Analysis Engine (`axumortem-engine` crate)

The core library. Zero knowledge of HTTP, databases, or frontend concerns. It takes raw bytes in and produces structured analysis results.

**Responsibilities:**
- Register and order analysis passes
- Execute passes in dependency order
- Provide a shared context for passes to store results
- Compute file hashes

**Key types:**
- `AnalysisEngine` — top-level orchestrator
- `AnalysisContext` — mutable state bag passed between passes
- `PassManager` — dependency resolution and sequential execution
- `AnalysisPass` — trait that every pass implements

### HTTP Server (`axumortem` crate)

A thin wrapper that exposes the engine over HTTP. It handles file uploads, database persistence, and result retrieval.

**Responsibilities:**
- Accept multipart file uploads and reject anything that is not an ELF, PE, or Mach-O file
- Run the engine in a separate process with a memory and a time limit
- Persist results to PostgreSQL
- Retrieve cached results by slug
- Health check endpoint

**Routes:**
- `POST /api/upload` — upload a binary, receive a slug
- `GET /api/analysis/{slug}` — retrieve full analysis results
- `GET /api/health` — 200 while the server can reach its database, 503 otherwise

### Frontend (`frontend/`)

React 19 SPA with tabbed analysis results. No business logic — it renders whatever the API returns.

**Responsibilities:**
- Drag-and-drop file upload
- Display analysis results across six tabs
- Render CFG visualizations using dagre graph layout
- Validate API responses with Zod schemas

## Pass-Based Pipeline

The analysis pipeline is the architectural centerpiece. Every analysis capability is a "pass" — an isolated unit that reads from the shared context, does its work, and writes results back.

### The AnalysisPass Trait

Every pass implements this trait:

```rust
pub trait AnalysisPass: Sealed + Send + Sync {
    fn name(&self) -> &'static str;
    fn dependencies(&self) -> &[&'static str];
    fn run(
        &self,
        ctx: &mut AnalysisContext,
    ) -> Result<(), EngineError>;
}
```

`name()` returns a unique identifier. `dependencies()` returns the names of passes that must run first. `run()` does the actual work, reading inputs from `ctx` and writing outputs back to `ctx`.

The `Sealed` supertrait prevents external code from implementing `AnalysisPass`. This is the sealed trait pattern — only the `axumortem-engine` crate can define passes:

```rust
mod private {
    pub trait Sealed {}
}

pub trait AnalysisPass: private::Sealed + Send + Sync {
    // ...
}
```

### The AnalysisContext

Context is the shared state bag that flows through the pipeline:

```rust
pub struct AnalysisContext {
    source: BinarySource,
    pub sha256: String,
    pub file_name: String,
    pub file_size: u64,
    pub format_result: Option<FormatResult>,
    pub import_result: Option<ImportResult>,
    pub string_result: Option<StringResult>,
    pub entropy_result: Option<EntropyResult>,
    pub disassembly_result: Option<DisassemblyResult>,
    pub threat_result: Option<ThreatResult>,
}
```

Each pass checks for its dependencies via `Option`. If `EntropyPass` needs format data, it calls `ctx.format_result.as_ref().ok_or_else(...)`. If the dependency isn't there, the pass fails with a `MissingDependency` error.

`BinarySource` supports two modes:

```rust
pub enum BinarySource {
    Mapped(Mmap),
    Buffered(Arc<[u8]>),
}
```

Memory-mapped files for large binaries analyzed from disk. Buffered byte arrays for binaries received over HTTP. Both implement `AsRef<[u8]>`, so passes don't care which mode is active.

### Topological Ordering

The PassManager sorts passes using Kahn's algorithm (BFS-based topological sort). This guarantees that every pass runs after its dependencies, regardless of registration order:

```rust
fn topological_order(
    passes: &[Box<dyn AnalysisPass>],
) -> Vec<usize> {
    let name_to_idx: HashMap<&str, usize> = passes
        .iter()
        .enumerate()
        .map(|(i, p)| (p.name(), i))
        .collect();

    let n = passes.len();
    let mut in_degree = vec![0usize; n];
    let mut adjacency: Vec<Vec<usize>> = vec![vec![]; n];

    for (idx, pass) in passes.iter().enumerate() {
        for dep_name in pass.dependencies() {
            if let Some(&dep_idx) = name_to_idx.get(dep_name) {
                adjacency[dep_idx].push(idx);
                in_degree[idx] += 1;
            }
        }
    }

    let mut queue: VecDeque<usize> = in_degree
        .iter()
        .enumerate()
        .filter(|&(_, deg)| *deg == 0)
        .map(|(i, _)| i)
        .collect();

    let mut order = Vec::with_capacity(n);

    while let Some(node) = queue.pop_front() {
        order.push(node);
        for &neighbor in &adjacency[node] {
            in_degree[neighbor] -= 1;
            if in_degree[neighbor] == 0 {
                queue.push_back(neighbor);
            }
        }
    }

    assert_eq!(
        order.len(), n,
        "cycle detected in pass dependencies"
    );

    order
}
```

The algorithm builds an adjacency list from dependency declarations, computes in-degrees, then processes nodes with zero in-degree first. If the final order doesn't include all passes, there's a cycle — which panics at engine construction time rather than failing silently at analysis time.

### Pass Dependency Graph

```
  FormatPass (no dependencies)
       │
       ├──────────┬──────────┬──────────┐
       │          │          │          │
       v          v          v          v
  ImportPass  StringPass  EntropyPass  DisasmPass
       │          │          │          │
       └──────────┴──────────┴──────────┘
                  │
                  v
             ThreatPass (depends on all previous)
```

`FormatPass` runs first because it has no dependencies. The four middle passes all depend on `FormatPass` but not on each other. `ThreatPass` names all five as dependencies and runs last. It computes the score from the format, import, string, and entropy results and its own YARA scan.

### Execution and Error Handling

The PassManager runs all passes in order, timing each one. If a pass fails, the error is recorded but execution continues — a failure in disassembly shouldn't prevent threat scoring from running on the import and entropy data that's already available. A panic counts as a failure too, because a malformed file can make a parser index past the end of its input:

```rust
pub fn run_all(
    &self,
    ctx: &mut AnalysisContext,
) -> PassReport {
    let mut outcomes = Vec::with_capacity(self.passes.len());

    for &idx in &self.order {
        let pass = &self.passes[idx];
        let start = Instant::now();
        let result = catch_unwind(AssertUnwindSafe(|| pass.run(ctx)))
            .unwrap_or_else(|payload| {
                Err(EngineError::PassPanicked {
                    pass: pass.name(),
                    reason: panic_message(payload.as_ref()),
                })
            });
        let duration_ms = start.elapsed().as_millis() as u64;

        let outcome = match result {
            Ok(()) => PassOutcome {
                name: pass.name(),
                success: true,
                duration_ms,
                error_message: None,
            },
            Err(e) => PassOutcome {
                name: pass.name(),
                success: false,
                duration_ms,
                error_message: Some(stored_text(&e.to_string())),
            },
        };

        outcomes.push(outcome);
    }

    PassReport { outcomes }
}
```

`PassReport` collects every outcome so the caller can inspect what succeeded, what failed, and how long each pass took. `stored_text` keeps the first 1,024 bytes of an error, because a message can quote a whole table of the file.

The failures reach the user. The server stores them in `failed_passes`, and `ThreatPass` sets the risk level to `Unknown` when the format, imports, strings, or entropy result is missing. A score that lacks its inputs would otherwise read as a clean bill of health.

## Data Flow

### Upload Flow

```
Client                    Axum                   Worker process        PostgreSQL
  │                         │                        │                     │
  │── POST /api/upload ────>│                        │                     │
  │   (multipart file)      │── wait for a slot      │                     │
  │                         │── extract_file()       │                     │
  │<── 413 FILE_TOO_LARGE ──│   (if over the limit)  │                     │
  │                         │── detect_format(data)  │                     │
  │<── 400 INVALID_BINARY ──│   (if not a binary)    │                     │
  │                         │── sha256_hex(data)     │                     │
  │                         │                        │                     │
  │                         │── find_slug_by_sha256 ─┼────────────────────>│
  │                         │<── Some(slug) ─────────┼─────────────────────│
  │<── { slug, cached: true }                        │       (if exists)   │
  │                         │                        │                     │
  │                         │  (if not cached)       │                     │
  │                         │── start, send file ───>│                     │
  │                         │                        │── FormatPass.run()  │
  │                         │                        │── ImportPass.run()  │
  │                         │                        │── StringPass.run()  │
  │                         │                        │── EntropyPass.run() │
  │                         │                        │── DisasmPass.run()  │
  │                         │                        │── ThreatPass.run()  │
  │                         │<── Report (JSON) ──────│                     │
  │                         │                        │                     │
  │                         │── BEGIN TRANSACTION ───┼────────────────────>│
  │                         │── replace_analysis ────┼────────────────────>│
  │                         │<── None ───────────────┼─────────────────────│
  │<── { slug, cached: true }                        │  (if another upload │
  │                         │                        │   was faster)       │
  │                         │── insert_pass_result ──┼──── (x6) ──────────>│
  │                         │── COMMIT ──────────────┼────────────────────>│
  │                         │                        │                     │
  │<── { slug, cached: false }                       │                     │
```

The SHA-256 check-and-return pattern means that a stored analysis is never repeated by the same engine. The first upload runs the full pipeline (which takes a few seconds for the largest binaries), but every subsequent upload of the same file returns instantly from the cache.

The check alone is not enough when the same new file arrives twice at the same time. Both uploads find nothing and both run the pipeline. The database then decides: its `UNIQUE` constraint makes the second `INSERT` wait for the first, and `ON CONFLICT DO NOTHING` turns the second one into no row instead of an error. `replace_analysis` returns `None`, and the server answers with the slug of the stored analysis.

A cached verdict is only as good as the rules that made it. Each row therefore carries the `ENGINE_VERSION` from `lib.rs`, and `find_slug_by_sha256` ignores rows of another version. The next upload of the file runs the pipeline again, and `replace_analysis` puts the new result in the place of the old one, under the same slug. Until then the old analysis can still be read. The API marks it with `is_outdated`, and the page says so. Whoever changes a rule, a threshold, or a parser has to raise the number, or every known file keeps its old verdict.

The worker is the server binary itself, started again with a different first argument. It reads the file from standard input and writes a report to standard output. If it dies, the client gets `ANALYSIS_FAILED` and the server carries on.

`MAX_CONCURRENT_ANALYSES` (default 2) is the number of slots. An upload waits for one before its body is read, so the slots also bound how many files are in memory. It gives the slot back when it is answered, when the client disconnects, or after `ANALYSIS_TIMEOUT` seconds (default 60).

### Retrieval Flow

```
Client                         Axum                     PostgreSQL
  │                              │                          │
  │── GET /api/analysis/{slug} ─>│                          │
  │                              │── wait for a slot        │
  │                              │── find_by_slug ─────────>│
  │                              │<── AnalysisRow ──────────│
  │                              │── find_pass_results ────>│
  │                              │<── Vec<PassResultRow> ───│
  │                              │                          │
  │                              │── put the JSON of each   │
  │                              │   pass under pass_name   │
  │                              │                          │
  │<── AnalysisResponse ─────────│                          │
```

Each pass result is stored in a JSON column and passed through as text. The server never turns it into a tree of values, which would take many times its size in memory.

Text takes memory too. PostgreSQL needs about six times the size of a result to store it and three times to read it, and the server holds two copies of an analysis while it writes the answer. Four limits keep the sum within what `compose.yml` gives the two containers:

| Limit | Value | What it applies to |
|-------|-------|--------------------|
| `MAX_RESULT_BYTES` in `worker.rs` | 16 MB | A single result. A larger one is not stored and shows up in `failed_passes` |
| `MAX_ANALYSIS_BYTES` in `worker.rs` | 32 MB | All results of a file together. The largest ones are left out until the rest fits |
| `result_transfer` in `AppState` | 1 | Analyses that are written to the database at the same time |
| `response_slots` in `AppState` | 2 | Analyses that are read from the database or sent to a client at the same time |

Ordinary programs stay well below the first two. Among the 700 largest programs and libraries of a Debian system that fit into an upload, the largest result has 10 MB and the largest analysis 24 MB. The verdict is among the smallest results, so no file can push it out.

An answer stays in memory until its client has read the last byte, so it keeps its slot for that long. This does not mean that two slow visitors can block everyone else. Nginx takes the answer off the server at full speed, writes what it cannot pass on yet to its disk, and feeds the visitor from there. A request that has no slot after 30 seconds fails, and the page tries again.

### When a Request Fails

The backend describes an error as `{ "error": { "code": ..., "message": ... } }`:

| Status | Code | Cause |
|--------|------|-------|
| 400 | `NO_FILE` | The form has no field called `file` |
| 400 | `INVALID_REQUEST` | The request is not a form, or the form is broken or incomplete |
| 400 | `INVALID_BINARY` | The file is not an ELF, PE, or Mach-O executable |
| 404 | `NOT_FOUND` | There is no analysis under this slug |
| 413 | `FILE_TOO_LARGE` | The upload is larger than `MAX_UPLOAD_SIZE` |
| 500 | `ANALYSIS_FAILED` | The analysis ran out of memory or time, or crashed |
| 500 | `INTERNAL` | Something is wrong with the server itself |
| 503 | `UNAVAILABLE` | The database is stopped, hangs, or takes nothing now |

The messages are written for the user. The reason of an `INTERNAL` or `UNAVAILABLE` error only goes to the log, because it can name tables, files, and hosts.

A database that hangs is harder to notice than one that is gone, because a query without an answer looks like a slow one. `pool_options` in `db/mod.rs` therefore gives every request five seconds to get a connection. That covers the ping that sqlx sends over a connection before it hands it out, so a database that hangs fails the first question of a request. An upload asks before it analyzes the file, and does not work for a minute on something that cannot be stored.

In the frontend, an Axios interceptor in `core/api/api.config.ts` turns every failed request into an `ApiError` with a code and the message of the backend. A proxy such as Nginx answers with a web page instead, and for that case `core/api/errors.ts` has texts of its own.

Everything else goes by the code. `query.config.ts` repeats a query up to three times when the network, the server, or a rate limit was in the way, and not at all when the analysis does not exist. The mutation cache shows the message of a failed upload. The analysis page says 404 only if the backend did, and shows the message otherwise.

## Design Patterns

### Sealed Trait Pattern

**Where:** `pass.rs`

**What:** The `AnalysisPass` trait requires `Sealed`, which is defined in a `mod private` block. Only types within the `axumortem-engine` crate can implement `Sealed`, which means only this crate can define analysis passes.

**Why:** This prevents downstream consumers from creating their own passes that could break invariants (like declaring circular dependencies or writing to context fields they shouldn't). If extensibility is needed later, it can be added through a plugin system with proper validation rather than through uncontrolled trait implementations.

**Trade-off:** Less flexible than an open trait, but the invariant protection is worth it for a security tool where pass ordering correctness matters.

### Context Object Pattern

**Where:** `context.rs`

**What:** `AnalysisContext` is a mutable struct passed through the entire pipeline. Each pass reads what it needs and writes its results.

**Why:** Passes need to share data without knowing about each other directly. The context acts as a typed blackboard. Using `Option<T>` for each result field means passes can check at runtime whether their dependencies produced output.

**Alternative considered:** Returning results from each pass and threading them through explicitly. Rejected because it creates tight coupling between passes and makes adding new passes require changing the orchestrator's type signature.

### Factory Registration

**Where:** `lib.rs`

**What:** All passes are registered in a single `vec![]` in `AnalysisEngine::new()`:

```rust
let passes: Vec<Box<dyn AnalysisPass>> = vec![
    Box::new(FormatPass),
    Box::new(ImportPass),
    Box::new(StringPass),
    Box::new(EntropyPass),
    Box::new(DisasmPass),
    Box::new(ThreatPass::new()?),
];
```

`ThreatPass` is the only pass with something to set up. It compiles the YARA rules, and a mistake in one of them makes `AnalysisEngine::new()` fail.

**Why:** Single point of registration. Adding a new pass means adding one line here plus the pass implementation. The topological sort handles ordering automatically — you don't need to worry about insertion order.

### Disposable Worker Process

**Where:** `worker.rs`

**What:** The server starts its own binary again for each analysis. `analyze()` and `supervise()` are the parent's side: the first says what to start, and the second sends the file, collects the report, and turns an early death into an error. `run()` is the child's side: it confines itself before it reads a single byte of the file.

```rust
let mut child = worker
    .env_clear()
    .envs(std::env::var_os(LOG_VARIABLE).map(|filter| (LOG_VARIABLE, filter)))
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .kill_on_drop(true)
    .spawn()?;
```

**Why:** A thread cannot be stopped from outside, and one that runs out of memory or stack aborts the whole process. A child process can be limited, killed, and thrown away. `env_clear` keeps the database password out of the process that handles hostile input. `kill_on_drop` ties the child to the request: when the request ends for any reason, so does the child.

**Trade-off:** Every analysis compiles the YARA rules again and moves the file and the report through a pipe. For a 15 KB program the whole process takes about 18 ms, 13 of them for the rules.

## Data Models

### Database Schema

```sql
CREATE TABLE analyses (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sha256         TEXT NOT NULL UNIQUE,
    file_size      BIGINT NOT NULL,
    format         TEXT NOT NULL,
    architecture   TEXT NOT NULL,
    entry_point    TEXT,
    threat_score   INTEGER,
    risk_level     TEXT,
    slug           TEXT NOT NULL UNIQUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    failed_passes  JSONB NOT NULL DEFAULT '[]',
    engine_version INTEGER NOT NULL
);

CREATE TABLE pass_results (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    analysis_id UUID NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    pass_name   TEXT NOT NULL,
    result      JSON NOT NULL,
    duration_ms INTEGER,
    UNIQUE(analysis_id, pass_name)
);
```

Two tables. `analyses` holds the summary metadata (what you'd show in a list view). `pass_results` holds the detailed output from each pass as JSON. This separation keeps the large results out of every query that does not need them, such as the search for a known hash.

Every pass ends up in exactly one of two places: its output in `pass_results`, or its name and the reason in `failed_passes`. When an input to the score is missing, `risk_level` is `NULL` and the page shows UNKNOWN.

The `sha256` column has a `UNIQUE` constraint — this is the deduplication key, together with `engine_version`. The `slug` is the last part of the URL, and for a new file it is the SHA-256 as well.

The name of the file is not in the table. Everyone who uploads the same bytes gets the same row, so a stored name would tell them what somebody else called the file. The browser remembers the name instead: the landing page hands it to the analysis page as `AnalysisRouteState`. Whoever opens the analysis from a link sees the start of the hash as its title.

### Engine Type System

The engine uses Rust enums extensively for type safety:

```rust
pub enum BinaryFormat { Elf, Pe, MachO }
pub enum Architecture { X86, X86_64, Arm, Aarch64, Other(String) }
pub enum RiskLevel { Benign, Low, Medium, High, Critical, Unknown }
pub enum EntropyClassification { Plaintext, NativeCode, Compressed, Packed, Encrypted }
pub enum FlowControlType { Next, Branch, ConditionalBranch, Call, Return, Interrupt }
pub enum CfgEdgeType { Fallthrough, ConditionalTrue, ConditionalFalse, Unconditional }
```

Every enum derives `Serialize` and `Deserialize`. The engine never deals with raw strings for these concepts — pattern matching enforces exhaustive handling.

### Addresses in JSON

An address is a `u64` in the engine and text in JSON, such as `"0xffffffff8100129c"`. JavaScript turns every JSON number into a double, and a double is exact only up to 2^53. The functions of a kernel are far above that. As numbers, their addresses would lose the last digits, and all instructions of a function would seem to share one address.

`address.rs` contains the conversion, and each field asks for it with `#[serde(with = "address")]`. The frontend keeps addresses as text and formats them with `BigInt`. Sizes and file offsets stay numbers. They are far below that limit, unless a file lies about them.

## Security Architecture

### Threat Model

**What we protect:**
- The analysis server against malicious binary uploads (the binary is untrusted input). A file can crash or exhaust the process that analyzes it, but not the server or the database
- The database against injection (values reach it as bound parameters, never as part of a query)
- The names that people give their files (the server throws them away)

**What we don't protect against:**
- Dynamic analysis escape (AXUMORTEM is static only — it never executes the binary)
- Someone who keeps every analysis slot busy (each upload can hold one for up to a minute, there is no login, and the limits in Nginx allow one visitor more uploads at a time than there are slots)
- Someone who has the same file. They can see that it was uploaded before (`cached`) and when (`created_at`)
- Someone who can write to the database. Nothing would reveal a changed result

Size is not what makes a file dangerous. Executable formats are full of counts, lengths, and offsets that a parser is tempted to believe. A Mach-O of 208 bytes can ask for one import to be repeated 2^40 times, and the export table of a 197-byte one can point back at itself, which sends a recursive reader straight through the end of its stack. The upload limit stops neither.

### Defense Layers

1. **Upload checks** — `MAX_UPLOAD_SIZE` (default 50MB) bounds the size in Nginx and in the backend, and files without an ELF, PE, or Mach-O signature are rejected before anything parses them
2. **Bounded work** — the size of the file decides how much work is done, never a number inside it. Section hashes read at most four times the file size however many sections overlap, the Mach-O import and export tables are read by loops that end with their bytes, and names, strings, export lists, and error messages are cut before they are stored
3. **Instruction/function caps** — Disassembly limits prevent pathological binaries from causing infinite loops
4. **Process isolation** — each analysis runs in its own process with `ANALYSIS_MEMORY_LIMIT` bytes (default 384 MB) and `ANALYSIS_TIMEOUT` seconds (default 60). This catches what the second layer cannot reach, because `goblin` believes some of the numbers it reads
5. **Concurrency limits** — `MAX_CONCURRENT_ANALYSES` (default 2) keeps the sum of the analyses within the memory of the container, and the limits in [Retrieval Flow](#retrieval-flow) do the same for their results
6. **Limits for each visitor** — in production, Nginx answers an API request with 429 when its sender makes more than 10 a second (after a burst of 20) or has more than 10 open at a time
7. **SQL injection prevention** — every query is a constant, and its values are bound parameters. SQLx can also check queries against a database at compile time, with its `query!` macros. This project uses the plain functions, so it builds without a database, and a typo in a query only shows when the query runs
8. **Security headers** — Nginx sends `X-Frame-Options`, `X-Content-Type-Options`, and three more with every page, file, and answer
9. **CORS configuration** — Configurable origin restrictions
10. **Deduplication** — SHA-256 check prevents re-analysis of known binaries (also prevents repeated expensive computation)

## Performance Considerations

### Bottlenecks

A release build analyzes a 45 MB Go program in about 0.8 seconds:

1. **String extraction** — two thirds of the time. Every string is classified, and that program has half a million of them.
2. **YARA scanning** — 55 ms, and 13 ms before that to compile the rules. For small files the compilation is most of the work.
3. **Disassembly** — 30 ms. The 50k instruction cap keeps the worst case bounded.
4. **Format parsing and entropy** — 20 ms each. Both have to read every byte, once to hash the sections and once to count byte values.

### Optimizations

- **SHA-256 deduplication** — the most impactful optimization. No analysis work for previously-seen binaries.
- **Running byte counts** — the entropy pass reads the file once and notes the byte counts so far every 4 KB. The counts of any section are the difference of two notes plus the bytes at its edges, so a section costs the same whether it spans a few kilobytes or the whole file.
- **Results stay text** — pass results travel from the worker to the database and from the database to the client as JSON text, without being parsed on the way.

### Scaling

**Vertical:** Raise `MAX_CONCURRENT_ANALYSES`. Each analysis is an independent process, so more cores means more concurrent analyses. Give the backend container `ANALYSIS_MEMORY_LIMIT` bytes more for each one.

**Horizontal:** The engine is stateless — the only shared state is PostgreSQL. Multiple backend instances behind a load balancer would work with no code changes. They share the stored analyses, and when two of them get the same new file at the same time, the database keeps one result and both answer with it. The limits in [Retrieval Flow](#retrieval-flow) apply to each instance, so give the PostgreSQL container 200 MB more for each one: 95 MB for the largest result being written, and 48 MB for each of two being read.

## Design Decisions

### Why a pass-based pipeline instead of a monolithic analyzer?

**Decision:** Each analysis capability is an independent pass with declared dependencies.

**Alternatives considered:**
- Monolithic function that does everything in sequence
- Event-driven architecture with message passing between analyzers

**Why passes won:** Modularity (add/remove capabilities without touching others), testability (each pass has isolated unit tests), partial results (if disassembly fails, you still get import analysis), and clear dependency management (topological sort handles ordering).

### Why Rust for the engine?

**Decision:** Rust for the analysis engine, which is the performance-critical component.

**Why:** Binary parsing is inherently unsafe territory — you're interpreting untrusted bytes as structured data. Rust's ownership model prevents buffer overflows, use-after-free, and data races that plague C/C++ binary analysis tools. The `goblin` crate parses all three formats. `iced-x86` provides high-performance disassembly. And `yara-x` (the official Rust YARA rewrite) eliminates FFI overhead.

Memory safety is not the same as robustness, though. Safe code can still allocate until nothing is left, recurse until the stack ends, or loop for hours. That is what the worker process is for.

### Why a process per analysis?

**Decision:** The server starts a new process for every upload instead of using a thread.

**Alternatives considered:**
- `spawn_blocking`, Tokio's thread pool for CPU-bound work
- A pool of long-running workers behind a queue

**Why a new process won:** `spawn_blocking` keeps the async runtime responsive, but a thread shares its fate with the server. It cannot be cancelled, `catch_unwind` does not catch a stack overflow or a failed allocation, and there is no memory limit for a single thread. A pool of workers would save about 15 ms for each upload, and would need its own code for restarts and for memory that a previous file left behind.

### Why store pass results as JSON?

**Decision:** Each pass result is serialized to JSON in a single column.

**Alternatives considered:**
- JSONB, the binary form of JSON in PostgreSQL
- Normalized tables for each pass (separate `entropy_results`, `import_results`, etc.)
- A document database (MongoDB, SurrealDB)

**Why JSON:** Pass result schemas change as passes evolve. Adding a field to `EntropyResult` requires zero database migrations — the column accepts whatever the serializer produces. Normalized tables would require a migration for every schema change. JSONB is the usual choice, because queries can look inside it and use an index. But nothing here queries the results, and PostgreSQL needs more than twenty times the size of the text in memory to build the binary form. A `JSON` column checks the syntax and stores the text.

The type of the column is only half of it. SQLx declares a `Json` value as JSONB whatever the column is, and PostgreSQL then builds the JSONB first and turns it back into text. `insert_pass_result` therefore binds the text and casts it with `$3::json`. For a result of 16.8 MB, PostgreSQL needs 95 MB that way, and 427 MB the other way.

**Trade-off:** Stored results keep the shape that they had when they were written. The frontend checks every answer against its Zod schemas, so a field that a later engine adds needs a default there, like `function_hints` and `virtual_size` have. Without it, the page could not open an outdated analysis. `AddressSchema` accepts numbers as well as text for the same reason.

### Why the SHA-256 as slug?

**Decision:** The URL of an analysis ends in the full SHA-256 hash of the file, 64 hex characters.

**Alternatives considered:**
- An auto-increment ID
- The first 12 characters of the hash

**Why the full hash won:** Deterministic — the same binary always produces the same URL. No sequential IDs to enumerate. A prefix has these advantages too and looks better, but it no longer belongs to one file. 12 hex characters are 48 bits, and there are 2^48, or 281 trillion, possible values. That sounds like plenty. But by the birthday paradox, someone who tries variants of a file finds two with the same prefix after about 2^24, or 17 million, attempts. On one core, that takes seconds. The second file of such a pair could not be stored, so an attacker could upload the harmless one first and keep the other from ever being analyzed.

`TWINS` in `tests/server.rs` turns `hello_elf` into such a pair. Both hashes start with `7c41ef02e853`.

**Trade-off:** The links are long. The page shows only the start of the hash and copies all of it on a click.

## Deployment Architecture

### Production

```
┌──────────────────────────────────────────────────┐
│ Docker Compose                                   │
│                                                  │
│  ┌──────────────────────┐                        │
│  │ Nginx (:22784)       │                        │
│  │ - serves static SPA  │                        │
│  │ - proxies /api → :3000                        │
│  └──────────┬───────────┘                        │
│             │                                    │
│  ┌──────────v───────────┐  ┌──────────────────┐  │
│  │ axumortem (:3000)    │  │ PostgreSQL       │  │
│  │ - Axum HTTP server   │──│ (:5432)          │  │
│  │ - analysis engine    │  │ - analyses table │  │
│  └──────────────────────┘  │ - pass_results   │  │
│                            └──────────────────┘  │
└──────────────────────────────────────────────────┘
```

Nginx is the only container with a published port, and that port is bound to `127.0.0.1`. To make the tool public, add a reverse proxy on the same machine, or the tunnel in `cloudflared.compose.yml`.

**One value, two places.** Nginx and the backend both have to know `MAX_UPLOAD_SIZE`. `infra/nginx/prod.nginx` is a template, and the Nginx image fills in the variable when the container starts.

**The address of the visitor.** Behind a tunnel or a proxy, every request reaches Nginx from the same address, and all visitors together would share one limit. Nginx therefore takes the last entry of `X-Forwarded-For`, if the request comes from a private address. The tunnel and the proxy put the address of the visitor there. The entries before it come from the visitor, who can write anything into them.

**Health.** The image has no HTTP client, so its health check runs the server binary with `--healthcheck`. That one asks `/api/health` of the running server and fails unless the answer is 200. If the database does not answer within 2 seconds, `/api/health` says 503, and `docker compose ps` shows the backend as unhealthy after three checks.

**Memory that is given back.** The analyses need most of the 1 GB of the backend container, so the server must not hold on to memory it has finished with. Two things would. SQLx keeps the buffers of a pooled connection as large as the largest result it has carried, so `after_release` in `main.rs` shrinks them. And glibc stops returning freed memory to the system after it has seen a few large buffers, so the Dockerfile fixes its threshold with `MALLOC_MMAP_THRESHOLD_`. Without the two, the server still holds 400 MB after it has sent the largest possible analysis 60 times. With them, it holds 3 MB.

**Stopping.** `docker stop` sends SIGTERM. The server then accepts no new connections, finishes the requests it has begun, and exits. Docker waits 10 seconds for that before it kills the process, so an upload that needs more time is lost and has to be repeated.

### Development

```
┌──────────────────────────────────────────────────┐
│ Docker Compose (dev)                             │
│                                                  │
│  ┌──────────────────────┐                        │
│  │ Vite (:15723)        │                        │
│  │ - HMR dev server     │                        │
│  │ - proxies /api → :3000                        │
│  └──────────────────────┘                        │
│                                                  │
│  ┌──────────────────────┐  ┌──────────────────┐  │
│  │ axumortem (:3000)    │  │ PostgreSQL       │  │
│  │ - cargo watch        │──│ (:5432)          │  │
│  │ - auto-rebuild       │  └──────────────────┘  │
│  └──────────────────────┘                        │
└──────────────────────────────────────────────────┘
```

The development setup serves the frontend from Vite's dev server (with HMR) and adds cargo watch for backend auto-rebuilds. The browser talks to Vite, and Vite passes `/api` on to the address in `VITE_API_TARGET` with the path unchanged. `dev.compose.yml` also starts an Nginx in front of both containers, for trying out its configuration.

## Extensibility

### Adding a New Pass

1. Create `passes/newpass.rs` with a struct that implements `Sealed` and `AnalysisPass`
2. Add a result field to `AnalysisContext` (e.g., `pub newpass_result: Option<NewPassResult>`)
3. Register the pass in `AnalysisEngine::new()` by adding `Box::new(NewPass)` to the vec
4. Map the name of the pass to its result field in `Report::new()` in `worker.rs`, so that the result gets stored
5. The topological sort handles ordering automatically based on your `dependencies()` return

### Adding a New Binary Format

1. Create `formats/newformat.rs` with the parser
2. Add a variant to `BinaryFormat` enum
3. Add the magic byte check in `formats::detect_format()` and the dispatch in `formats::parse_format()`
4. Add format-specific info struct if needed (like `PeInfo`, `ElfInfo`)

## Limitations

- **Static analysis only** — no sandbox execution, no behavioral monitoring. A binary that decrypts its payload at runtime will show encrypted entropy but no unpacked code.
- **x86/x86_64 disassembly only** — ARM, MIPS, and RISC-V binaries get all other passes but no disassembly or CFG.
- **No cross-reference analysis** — the disassembler doesn't track data references (which functions read which strings), only control flow.
- **Single-file analysis** — can't analyze multi-binary packages (MSI installers, APKs with native libs) as a unit.
- **One slice of a universal Mach-O** — only the first architecture that parses is disassembled and checked for imports. Malicious code that exists only in another slice can show up in the strings and YARA matches, which cover the whole file, but not in the imports or the disassembly.
- **No incremental analysis** — the server keeps results, not files. After a change to the YARA rules, every known binary has to be uploaded again before it gets a new verdict, and all six passes run again.

## Next Steps

Continue to [03 - Implementation](03-IMPLEMENTATION.md) for a code-level walkthrough of how each pass is built, with real snippets from the codebase.
