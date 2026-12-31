# Binary Analysis Tool: Implementation

This module walks through how each major component is built, using real code from the codebase. We'll trace the analysis pipeline from binary upload to threat score.

## File Structure Walkthrough

```
backend/crates/
├── axumortem-engine/src/
│   ├── lib.rs              Engine orchestrator — registers passes, computes SHA-256
│   ├── types.rs            Enums shared across passes (BinaryFormat, RiskLevel, etc.)
│   ├── address.rs          Writes addresses as hexadecimal text in JSON
│   ├── context.rs          AnalysisContext — the mutable state bag for the pipeline
│   ├── pass.rs             AnalysisPass trait, PassManager, topological sort
│   ├── error.rs            EngineError enum (parse failures, missing dependencies)
│   ├── yara.rs             YaraScanner with 14 built-in detection rules
│   ├── formats/
│   │   ├── mod.rs          FormatResult structs, anomaly enums, parse dispatch
│   │   ├── elf.rs          ELF parser (sections, segments, RELRO, PIE detection)
│   │   ├── pe.rs           PE parser (imports, TLS callbacks, overlay detection)
│   │   ├── macho.rs        Mach-O parser (universal binaries, code signatures)
│   │   └── dyld.rs         Mach-O import and export tables
│   └── passes/
│       ├── format.rs       Pass 1 — binary format identification
│       ├── imports.rs      Pass 2 — import/export extraction + suspicious API flagging
│       ├── strings.rs      Pass 3 — string extraction in ASCII and UTF-16LE
│       ├── entropy.rs      Pass 4 — Shannon entropy + packer detection
│       ├── disasm.rs       Pass 5 — x86/x86_64 disassembly + CFG construction
│       └── threat.rs       Pass 6 — 8-category scoring + MITRE mapping
│
└── axumortem/src/
    ├── main.rs             Server startup, signal handling, graceful shutdown
    ├── config.rs           CLI args + environment configuration
    ├── state.rs            AppState (database pool, config, memory limits)
    ├── worker.rs           Runs the engine in a process of its own
    ├── error.rs            API error types → HTTP status codes
    ├── routes/
    │   ├── upload.rs       POST /api/upload — multipart handling + analysis dispatch
    │   ├── analysis.rs     GET /api/analysis/{slug} — result retrieval
    │   └── health.rs       GET /api/health — asks the database, and the --healthcheck command
    ├── db/
    │   ├── models.rs       Database row structs (AnalysisRow, PassResultRow)
    │   └── queries.rs      SQL operations (insert or replace, find by SHA-256, find by slug)
    └── middleware/
        └── cors.rs         CORS layer configuration
```

## Building the Engine

The engine is the entry point that wires everything together. When `AnalysisEngine::new()` is called, it creates all six passes and hands them to the `PassManager`, which topologically sorts them:

```rust
pub struct AnalysisEngine {
    pass_manager: PassManager,
}

impl AnalysisEngine {
    pub fn new() -> Result<Self, EngineError> {
        let passes: Vec<Box<dyn pass::AnalysisPass>> =
            vec![
                Box::new(FormatPass),
                Box::new(ImportPass),
                Box::new(StringPass),
                Box::new(EntropyPass),
                Box::new(DisasmPass),
                Box::new(ThreatPass::new()?),
            ];

        let pass_manager = PassManager::new(passes);

        Ok(Self { pass_manager })
    }
}
```

The registration order doesn't matter — passes can be listed in any order because the topological sort resolves execution order from their declared dependencies. `ThreatPass` could be first in the vec and it would still run last, because it depends on everything else. It is also the only pass that can fail here, because its `new()` compiles the YARA rules.

The `analyze` method creates a fresh `AnalysisContext`, runs all passes, and returns both the context (with results) and a report (with timing/error info):

```rust
pub fn analyze(
    &self,
    data: &[u8],
    file_name: &str,
) -> (AnalysisContext, PassReport) {
    let sha256 = compute_sha256(data);
    let file_size = data.len() as u64;
    let mut ctx = AnalysisContext::new(
        BinarySource::Buffered(Arc::from(data)),
        sha256,
        file_name.to_string(),
        file_size,
    );
    let report = self.pass_manager.run_all(&mut ctx);
    (ctx, report)
}
```

The binary data is wrapped in `Arc<[u8]>` so it can be shared without copying. The `BinarySource::Buffered` variant is used for HTTP uploads; `BinarySource::Mapped` would be used for memory-mapped files from disk.

## Building the Format Parser

The format pass is the simplest — it delegates to `formats::parse_format()`:

```rust
pub struct FormatPass;

impl AnalysisPass for FormatPass {
    fn name(&self) -> &'static str {
        "format"
    }

    fn dependencies(&self) -> &[&'static str] {
        &[]
    }

    fn run(
        &self,
        ctx: &mut AnalysisContext,
    ) -> Result<(), EngineError> {
        let result = formats::parse_format(ctx.data())?;
        ctx.format_result = Some(result);
        Ok(())
    }
}
```

No dependencies — this pass always runs first. The `parse_format` function uses `goblin`'s auto-detection to identify the format from magic bytes and dispatch to the appropriate parser (ELF, PE, or Mach-O).

### When a Table Is Broken

`goblin` parses the whole file or nothing. The operating system is less strict: it skips the parts it does not need. An attacker can use the difference and break a table that only analysis tools read. `with_object`, which both the format and the import pass go through, therefore tries twice:

```rust
let reason = match Object::parse(data) {
    Ok(object) => return read(object, data, None),
    Err(error) => error.to_string(),
};
if let Some((image, table)) = without_unloaded_tables(data)
    && let Ok(object) = Object::parse(&image)
{
    let anomaly = FormatAnomaly::MalformedTable {
        table: table.into(),
        reason,
    };
    return read(object, &image, Some(anomaly));
}
Err(EngineError::InvalidBinary { reason })
```

`without_unloaded_tables` returns a copy of the file in which the header fields that point to those tables are zero: the section headers of an ELF, or the certificate and debug directories of a PE. The second attempt sees a file without them, and the result carries a `MalformedTable` anomaly.

An ELF without section headers has no `.text` to disassemble. `FormatResult::analysis_regions()` handles that for the later passes. It returns the sections, plus the segments that the system loads when there are no sections or none of them contains the entry point.

### Anomalies

The result includes structural anomaly detection. The anomaly enum covers specific red flags:

```rust
pub enum FormatAnomaly {
    EntryPointOutsideText { ep: u64, section: String },
    EntryPointInLastSection { ep: u64, section: String },
    EntryPointOutsideSections { ep: u64 },
    RwxSection { name: String },
    EmptySectionName { index: usize },
    StrippedBinary,
    SuspiciousSectionName { name: String, reason: String },
    ZeroSizeCodeSection { name: String },
    VirtualRawSizeMismatch { name: String, virtual_size: u64, raw_size: u64, ratio: f64 },
    OverlayData { offset: u64, size: u64 },
    TlsCallbacksPresent { count: usize },
    NoImportTable,
    SuspiciousTimestamp { value: u32, reason: String },
    MalformedTable { table: String, reason: String },
}
```

Each anomaly variant carries its own evidence — the entry point address, the section name, the ratio value. This isn't just "something is wrong," it's "here's exactly what's wrong and the numbers to prove it." On the overview tab, `formatAnomaly` in the frontend writes it out: `EntryPointInLastSection: ep=0x00004040 section=.bss`.

The threat pass does not look at the entry point again. It turns the three entry point anomalies and the TLS callbacks into points, so the overview tab and the score cannot disagree. Two rules keep ordinary files out of `detect_entry_point_anomalies`: an entry point of 0 means that the file has none, and `contains_address` skips sections that are not loaded:

```rust
pub fn contains_address(&self, address: u64) -> bool {
    self.is_mapped()
        && address
            .checked_sub(self.virtual_address)
            .is_some_and(|distance| distance < self.virtual_size)
}
```

### Section Hashing

Every section gets its own SHA-256 hash. This enables section-level diffing between binaries — if two binaries share the same `.text` hash but different `.rsrc` hashes, the modification was in the resource section (common in trojanized software where the code is identical but the payload is embedded in resources).

Sections of a normal file do not overlap, so hashing all of them reads the file about once. Nothing enforces that, though: 65,535 section headers can each claim all 50 MB. `SectionHasher` has a budget of four times the file size and leaves the hash empty once that is used up:

```rust
fn hash(&mut self, offset: u64, size: u64) -> String {
    let bytes = file_range(self.data, offset, size);
    match self.budget.checked_sub(bytes.len() as u64) {
        Some(rest) if !bytes.is_empty() => {
            self.budget = rest;
            crate::sha256_hex(bytes)
        }
        _ => String::new(),
    }
}
```

## Building the Import Analysis Pass

The import pass extracts function imports, flags suspicious APIs, and detects dangerous combinations:

```rust
pub struct SuspiciousApiDef {
    pub name: &'static str,
    pub tag: &'static str,
    pub mitre_id: &'static str,
}

pub const SUSPICIOUS_APIS: &[SuspiciousApiDef] = &[
    SuspiciousApiDef {
        name: "VirtualAllocEx",
        tag: "injection",
        mitre_id: "T1055",
    },
    SuspiciousApiDef {
        name: "WriteProcessMemory",
        tag: "injection",
        mitre_id: "T1055",
    },
    SuspiciousApiDef {
        name: "CreateRemoteThread",
        tag: "injection",
        mitre_id: "T1055",
    },
    SuspiciousApiDef {
        name: "IsDebuggerPresent",
        tag: "anti-debug",
        mitre_id: "T1622",
    },
    // ... 22 suspicious APIs total
];
```

Each API definition includes a `tag` for grouping (injection, hollowing, anti-debug, persistence) and a MITRE ATT&CK technique ID. The pass matches import names against this list and also checks for combinations — groups of APIs that together indicate a specific attack technique.

Combination detection checks for each group whether every name in it matches an import. The process injection chain requires three specific APIs to all be present in the same binary. Finding just one of them is notable; finding all three is a strong indicator.

`TECHNIQUES` holds the official name and the tactics of every technique ID that appears in the two lists, and the threat pass looks them up when it builds the MITRE list. A combination without a fitting technique has an empty ID. It scores like any other and is left out of that list. A test compares the table with the IDs in use, so a new ID without a name does not get through.

The names in both lists are plain C names. `matches_api` allows for the spelling of each platform:

```rust
pub(crate) fn matches_api(symbol: &str, api_name: &str) -> bool {
    c_name(symbol)
        .strip_prefix(api_name)
        .is_some_and(|suffix| matches!(suffix, "" | "A" | "W"))
}
```

`c_name` removes the underscore that Mach-O puts in front of C symbols. `A` and `W` are the endings of Windows functions that take text. A name in a combination can also end in `*`, as in `exec*`, which matches `execve`, `execl`, and the rest of the family.

### Linux Import Handling

Linux ELF binaries don't have a Windows-style import table. Instead, the pass extracts dynamic symbols and matches them against Linux-specific suspicious APIs: `ptrace` (process debugging/injection), `mmap` + `mprotect` (runtime code generation), `dlopen` + `dlsym` (dynamic loading), and `connect` + `dup2` + `exec*` (reverse shell).

The `dup2` matters. Many ordinary programs connect to something and start other programs. A shell on a socket also needs its standard input and output replaced by that socket.

### Mach-O Import Handling

Mach-O stores its imports as instructions for the dynamic linker, in one of two forms. Older files carry a small bytecode: set the library, set the name, bind it here, repeat this many times. Newer files have a table of names and chained pointers. The exports are a prefix tree in both.

`formats/dyld.rs` reads all of these itself, because `goblin` 0.9 expands the repeat count in memory and walks the tree by recursion. The reader in `dyld.rs` records an import once, however often it is bound. The tree is walked with a list of nodes to visit and a set of nodes already seen, so a tree that points back at its own root ends like any other.

## Building the String Extraction Pass

String extraction is deceptively complex. The pass handles two encodings, 14 categories, and multiple detection strategies:

```rust
pub struct ExtractedString {
    pub value: String,
    pub offset: u64,
    pub encoding: StringEncoding,
    pub length: usize,
    pub category: StringCategory,
    pub is_suspicious: bool,
    pub section: Option<String>,
}
```

Each string gets an offset (position in the binary), encoding, category, suspicion flag, and the section it was found in (if it falls within a known section boundary).

### ASCII Extraction

The ASCII extractor walks every byte in the binary, building strings from sequences of printable characters (0x20-0x7E plus tab, newline, carriage return). When the sequence reaches `MIN_STRING_LENGTH` (4 characters) and a non-printable byte is hit, the string is finalized.

### UTF-16LE Extraction

Windows binaries store many strings in UTF-16LE. The extractor scans for pairs of bytes where the second byte is 0x00 (the common case for ASCII characters encoded as UTF-16LE). This catches most English-language strings in PE binaries that ASCII extraction would miss.

After each run of such pairs the scan continues at the next byte, not at the next pair, because a string can start at an odd offset as well:

```rust
let end = start + 2 * length;
if length >= MIN_STRING_LENGTH {
    // ...
    out.add(&text, start as u64, StringEncoding::Utf16Le);
}
start = end.max(start + 1);
```

### Category Detection

Each extracted string runs through a categorization pipeline. The detection logic is pattern-based without using regex for performance:

```rust
const URL_PREFIXES: &[&str] = &["http://", "https://", "ftp://"];

const SHELL_INDICATORS: &[&str] = &[
    "cmd.exe", "cmd /c", "cmd /k",
    "powershell", "pwsh",
    "/bin/sh", "/bin/bash", "/bin/zsh",
    "bash -c", "sh -c",
    "| bash", "|bash",
    "| /bin/sh", "|/bin/sh",
    "| /bin/bash", "|/bin/bash",
];

const PACKER_SIGNATURES: &[&str] = &[
    "UPX!", ".MPRESS", ".themida",
    ".vmp0", ".vmp1", ".vmp2", ".enigma",
    "PECompact2", ".aspack", "MEW ",
];

const ANALYSIS_TOOLS: &[&str] = &[
    "x64dbg", "x32dbg", "ollydbg", "ida pro", "ghidra",
    // ...
];

const ANTI_ANALYSIS_INDICATORS: &[&[&str]] = &[
    VM_STRINGS, SANDBOX_STRINGS, PROC_SELF_FILES, TRACER_PID,
    ANALYSIS_TOOLS,
];

const AUTOSTART_REGISTRY_KEY: &str = "currentversion\\run";
```

URL detection checks prefixes. IP address detection validates four dot-separated octets in the 0-255 range. Shell command detection matches against known shell interpreters and pipe patterns. Anti-analysis detection looks for debugger, VM, and sandbox tool names. All but the last of its lists come from `threat.rs`, which gives points for the same names.

These checks and the one for the autostart key ignore upper and lower case, so `classify` lowers each string once and the tables hold lower case only. `VBOX` is the exception, because in lower case it is part of too many other words.

The order of the checks decides what a string is when it fits twice. `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` is a registry key, but what an analyst wants to know is that it starts a program at every logon, so it counts as `PersistencePath`.

### Base64 Detection

The pass flags potential Base64-encoded data using structural validation rather than attempting to decode:

- Minimum 20 characters
- Only valid Base64 characters (A-Z, a-z, 0-9, +, /)
- Proper padding (= or == at end, if present)
- A length that is a multiple of four, because Base64 encodes in blocks of four characters
- Upper and lower case letters, and either padding or a character that is not a letter

The last two rules keep identifiers out. Function and class names are made of Base64 characters as well, and a large program has thousands of them.

The threat pass specifically flags `TVqQ`, `TVpQ`, `TVoA`, `TVpB` prefixes — these are Base64 encodings of the MZ PE header, indicating an embedded Windows executable.

### Statistics

The pass computes aggregate statistics alongside the raw string list:

```rust
pub struct StringStatistics {
    pub total: usize,
    pub by_encoding: HashMap<StringEncoding, usize>,
    pub by_category: HashMap<StringCategory, usize>,
    pub suspicious_count: usize,
}
```

This gives the threat scorer and the frontend quick summary data without reprocessing the full string list.

### Storing a Part of the Strings

A 45 MB Go program contains half a million strings. As JSON they take 71 MB, and PostgreSQL needs about six times that to store them. `StringCollector` therefore separates counting from storing:

```rust
let is_full = self.stored_bytes >= MAX_STORED_BYTES - STORED_STRING_OVERHEAD;
if is_full && self.stored.keys().next().is_some_and(|last| rank < *last) {
    return;
}
```

By the time `add` reaches these lines, the string is already in the statistics. `stored` is a `BTreeMap` ordered by rank. The first string of each category and the first with each phrase that a scoring rule looks for rank highest, and since there are only a few dozen of them, they always stay. Suspicious strings and URLs come next, then strings with a category, then generic ones, and within each group a longer string ranks above a shorter one. When the store is full, a string only gets in by pushing out one of lower rank.

What gets stored must not change the verdict. If it did, 8 MB of harmless Base64 would be enough to push the address of a C2 server out of the store and out of the score. The collector therefore notes the scored phrases of every string that passes by, and the rules ask `StringResult::mentions_any()` instead of searching the stored list.

## Building the Entropy Analysis Pass

The entropy pass combines Shannon entropy calculation with structural analysis to detect packing:

```rust
impl AnalysisPass for EntropyPass {
    fn name(&self) -> &'static str {
        "entropy"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["format"]
    }

    fn run(
        &self,
        ctx: &mut AnalysisContext,
    ) -> Result<(), EngineError> {
        let format_result = ctx
            .format_result
            .as_ref()
            .ok_or_else(|| EngineError::MissingDependency {
                pass: "entropy".into(),
                dependency: "format".into(),
            })?;

        let data = ctx.data();
        let regions = format_result.analysis_regions();
        let result = analyze_entropy(
            data,
            &regions,
            format_result.entry_point,
        );
        ctx.entropy_result = Some(result);
        Ok(())
    }
}
```

The dependency check pattern appears in every pass that requires prior results. If `format_result` is `None` (because `FormatPass` failed), the entropy pass returns a `MissingDependency` error rather than panicking.

### Shannon Entropy Implementation

The core entropy calculation is compact:

```rust
fn shannon_entropy(counts: &[u32; BYTE_RANGE], size: u64) -> f64 {
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = f64::from(count) / size as f64;
            -p * p.log2()
        })
        .sum()
}
```

A fixed-size array of 256 counters (one per possible byte value) goes in. The Shannon formula does the rest: for each byte value that appears at least once, compute `-(p * log2(p))` and sum. The result ranges from 0.0 (all identical bytes) to 8.0 (perfectly random).

The `filter(|&&count| count > 0)` is important — `log2(0)` is negative infinity. Byte values that never appear are skipped entirely.

### Counting Bytes Once

Counting the bytes of every section separately is fine until a file declares thousands of sections that each cover all of it. `ByteCounts` reads the file once and saves the counts so far after every 4,096 bytes. The counts of a range are then the counts before its end minus the counts before its start:

```rust
fn entropy(&self, offset: u64, size: u64) -> f64 {
    let end = offset.saturating_add(size);
    if size == 0 || end > self.data.len() as u64 {
        return 0.0;
    }
    let mut counts = self.before(end as usize);
    for (count, earlier) in counts.iter_mut().zip(self.before(offset as usize)) {
        *count -= earlier;
    }
    shannon_entropy(&counts, size)
}
```

`before` starts from the nearest saved counts and adds the remaining bytes, fewer than 4,096 of them. The result is exact, and it costs the same for a small section and for one that spans the file.

### Per-Section Analysis

The pass calculates entropy for each section individually, not just the binary as a whole:

```rust
for section in sections {
    let entropy = counts.entropy(section.raw_offset, section.raw_size);
    let classification = classify_entropy(entropy);
    let vr_ratio = if section.raw_size > 0 {
        section.virtual_size as f64 / section.raw_size as f64
    } else {
        0.0
    };
    let is_empty_code = has_code
        && section.permissions.execute
        && section.raw_size == 0
        && section.virtual_size > 0;

    let mut flags = Vec::new();

    if entropy > HIGH_ENTROPY_THRESHOLD {
        flags.push(EntropyFlag::HighEntropy);
    }
    if vr_ratio > VIRTUAL_RAW_RATIO_THRESHOLD {
        flags.push(EntropyFlag::HighVirtualToRawRatio);
    }
    if is_empty_code {
        flags.push(EntropyFlag::EmptyRawData);
    }
    if section.permissions.is_rwx() {
        flags.push(EntropyFlag::Rwx);
    }
    // ...
}
```

Per-section analysis matters because a binary can have a normal `.text` section (entropy ~6.2) but a packed `.rsrc` section (entropy ~7.8). Overall entropy might average out to ~6.6, which looks like ordinary code. Per-section analysis catches the packed section that overall analysis would miss.

The `execute` in `is_empty_code` keeps `.bss` and `.tbss` out. Every program with global variables has an empty data section like these. `has_code` says that at least one executable section does have bytes in the file, because something has to unpack the missing code. A separate debug file, such as the dSYM of a Mach-O program, describes sections with code and contains none of them.

Both conditions rely on the permissions, and in a Mach-O object file those say nothing. All its sections share one segment that may be read, written, and executed, and only the linker sorts them into segments of their own. `permissions_once_linked` in `formats/macho.rs` therefore looks at the attributes of each section, which mark the ones with instructions, and at the segment that the linker will put it in.

### PUSHAD Detection

A simple but effective heuristic: check if the first byte at the entry point is `0x60` (the x86 PUSHAD opcode). UPX and many other packers save all registers with PUSHAD before executing the unpacking stub:

```rust
if first_byte == PUSHAD_OPCODE {
    packing_indicators.push(PackingIndicator {
        indicator_type: "entry_point".into(),
        description: "PUSHAD at entry point".into(),
        evidence: format!(
            "byte 0x{PUSHAD_OPCODE:02x} at EP offset 0x{ep_file_offset:x}"
        ),
        packer_name: None,
    });
}
```

### Packing Decision

Packing detection combines all signals: a section name that `packer_of_section` in `formats/mod.rs` knows sets `packer_name` directly. So does the magic `UPX!` in the first 4,096 bytes when some region has an entropy above 7.0, which is how a packed ELF without any section names is recognized. Structural indicators (empty raw data with virtual allocation, high V/R ratio) accumulate a count. If a packer name is identified OR enough structural indicators fire, packing is flagged:

```rust
let packing_detected = packer_name.is_some()
    || structural_count >= STRUCTURAL_INDICATORS_FOR_PACKING;
```

`STRUCTURAL_INDICATORS_FOR_PACKING` is 2 — you need at least two structural indicators to flag packing without a known packer name. This prevents false positives from a single anomalous section.

## Building the Disassembly Pass

The disassembly pass converts raw machine code into structured instructions, basic blocks, and control flow graphs:

```rust
impl AnalysisPass for DisasmPass {
    fn name(&self) -> &'static str {
        "disasm"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["format"]
    }

    fn run(
        &self,
        ctx: &mut AnalysisContext,
    ) -> Result<(), EngineError> {
        let format_result = ctx.format_result.as_ref()
            .ok_or_else(|| EngineError::MissingDependency {
                pass: "disasm".into(),
                dependency: "format".into(),
            })?;

        let arch = &format_result.architecture;
        let bits = match arch {
            Architecture::X86 => 32u32,
            Architecture::X86_64 => 64,
            _ => {
                ctx.disassembly_result = Some(empty_result(
                    format_result.bits,
                    format_result.entry_point,
                ));
                return Ok(());
            }
        };

        let data = ctx.data();
        let regions = format_result.analysis_regions();
        let entry_point = format_result.entry_point;

        let mut seeds = vec![entry_point];
        seeds.extend_from_slice(&format_result.function_hints);

        let result = disassemble(data, &regions, bits, entry_point, &seeds);
        ctx.disassembly_result = Some(result);
        Ok(())
    }
}
```

Non-x86 architectures get an empty result rather than an error. This is intentional — a Mach-O AArch64 binary should still get format parsing, import analysis, strings, entropy, and threat scoring. Only disassembly is skipped.

### Recursive Descent

The disassembler uses a worklist-based recursive descent approach. Starting from seed addresses (the entry point, plus the functions in the symbol table of an ELF or Mach-O or in the export table of a PE), it discovers functions by following call instructions:

```rust
fn disassemble(
    data: &[u8],
    sections: &[SectionInfo],
    bits: u32,
    entry_point: u64,
    seeds: &[u64],
) -> DisassemblyResult {
    let code_sections: Vec<&SectionInfo> = sections
        .iter()
        .filter(|s| s.permissions.execute)
        .collect();

    let mut functions = Vec::new();
    let mut visited_functions = HashSet::new();
    let mut total_instructions = 0;
    let mut function_queue: VecDeque<u64> =
        seeds.iter().copied().collect();

    while let Some(func_addr) = function_queue.pop_front() {
        if functions.len() >= MAX_FUNCTIONS
            || total_instructions >= MAX_INSTRUCTIONS
        {
            break;
        }
        if !visited_functions.insert(func_addr) {
            continue;
        }
        if code_at(data, &code_sections, func_addr).is_none() {
            continue;
        }

        let (func_info, discovered_calls) =
            disassemble_function(
                data, &code_sections,
                bits, func_addr,
                entry_point != 0 && func_addr == entry_point,
                MAX_INSTRUCTIONS - total_instructions,
            );

        total_instructions += func_info.instruction_count;
        functions.push(func_info);

        for call_target in discovered_calls {
            if !visited_functions.contains(&call_target) {
                function_queue.push_back(call_target);
            }
        }
    }
    // ...
}
```

The `visited_functions` set prevents infinite loops (recursive calls). The `MAX_FUNCTIONS` (1,000) and `MAX_INSTRUCTIONS` (50,000) caps prevent pathological binaries from causing the analyzer to hang. Each function's `disassemble_function` call returns both the function info AND a list of call targets it discovered — those targets get pushed onto the worklist for later processing.

`code_at` translates a virtual address into the bytes from there to the end of its executable section, and returns `None` for an address outside of them. The decoder never sees the bytes of a neighboring section.

Software interrupts need care. `iced-x86` reports every `int` as an interrupt that ends a block. That is right for `int3`, which stops the program, but `int 0x80` is a system call on 32-bit Linux, and the code after it does run:

```rust
fn flow_control(instr: &Instruction) -> FlowControl {
    if instr.code() == Code::Int_imm8 && SYSTEM_CALL_VECTORS.contains(&instr.immediate8()) {
        return FlowControl::Call;
    }
    instr.flow_control()
}
```

`describe` turns a decoded instruction into the text of the listing. `iced-x86` formats the mnemonic and the operands separately, and counts prefixes as part of the mnemonic. That matters to a reader: `rep movsb` copies a block and `movsb` a single byte, and `lock cmpxchg` is atomic while `cmpxchg` is not.

### CFG Construction

Each function produces a control flow graph with nodes (basic blocks) and edges (control flow transitions):

```rust
pub struct FunctionCfg {
    pub nodes: Vec<CfgNode>,
    pub edges: Vec<CfgEdge>,
}

pub struct CfgNode {
    pub id: u64,
    pub label: String,
    pub instruction_count: usize,
    pub instructions_preview: String,
}

pub struct CfgEdge {
    pub from: u64,
    pub to: u64,
    pub edge_type: CfgEdgeType,
}
```

Basic block boundaries are determined by branch targets (the start of a block) and branch instructions (the end of a block). The edge type distinguishes between conditional branches (true/false), unconditional jumps, and fallthroughs (sequential execution to the next block). A call neither ends a block nor adds an edge. Its target goes to the function queue and gets a graph of its own.

## Building the Threat Scoring Pass

The threat pass is the most complex — it aggregates findings from every other pass into a unified score:

```rust
pub struct ThreatPass {
    scanner: YaraScanner,
}

impl AnalysisPass for ThreatPass {
    fn name(&self) -> &'static str {
        "threat"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["format", "imports", "strings", "entropy", "disasm"]
    }

    fn run(
        &self,
        ctx: &mut AnalysisContext,
    ) -> Result<(), EngineError> {
        let yara_matches = self.scanner.scan(ctx.data())?;

        let format_result = ctx.format_result.as_ref();
        let import_result = ctx.import_result.as_ref();
        let string_result = ctx.string_result.as_ref();
        let entropy_result = ctx.entropy_result.as_ref();

        let result = compute_threat_score(
            format_result,
            import_result,
            string_result,
            entropy_result,
            &yara_matches,
        );
        ctx.threat_result = Some(result);
        Ok(())
    }
}
```

Notice that ThreatPass depends on all five other passes. It also runs YARA scanning here rather than in a separate pass, because YARA matches feed directly into the threat score and nowhere else in the pipeline. The scanner is a field of the pass, so an engine compiles the rules once, however many files it analyzes.

### Scoring Architecture

Each scoring category is an independent function that returns a `ScoringCategory`:

```rust
pub fn compute_threat_score(
    format_result: Option<&FormatResult>,
    import_result: Option<&ImportResult>,
    string_result: Option<&StringResult>,
    entropy_result: Option<&EntropyResult>,
    yara_matches: &[YaraMatch],
) -> ThreatResult {
    let cat_import = score_imports(import_result, string_result);
    let cat_entropy = score_entropy(entropy_result);
    let cat_packing = score_packing(entropy_result, format_result, string_result);
    let cat_strings = score_strings(string_result);
    let cat_sections = score_sections(format_result);
    let cat_ep = score_entry_point(format_result);
    let cat_anti = score_anti_analysis(import_result, string_result);
    let cat_yara = score_yara(yara_matches);
    // ...
}
```

Each `score_*` function independently evaluates its category and caps the result at the category maximum. The result includes every individual scoring rule that fired, with its point value and evidence string. This makes the scoring fully transparent — the analyst can see exactly why the score is what it is.

### Category Caps

Constants define the maximum points per category:

```rust
const IMPORT_MAX: u32 = 20;
const ENTROPY_MAX: u32 = 15;
const PACKING_MAX: u32 = 15;
const STRING_MAX: u32 = 10;
const SECTION_MAX: u32 = 10;
const ENTRY_POINT_MAX: u32 = 10;
const ANTI_ANALYSIS_MAX: u32 = 10;
const YARA_MAX: u32 = 10;
```

The caps ensure no single category dominates. A binary that triggers every import rule possible still gets at most 20 points from imports, leaving the other 80 points to be determined by the remaining seven categories.

### What Counts as Unusual

Some rules compare a number with a limit, and a wrong limit makes the rule useless. The number of sections is an example:

```rust
let max_normal_sections = match fr.format {
    BinaryFormat::Pe => MAX_NORMAL_PE_SECTIONS,
    BinaryFormat::Elf | BinaryFormat::MachO => MAX_NORMAL_SECTIONS,
};
```

Windows programs usually have five to ten sections. The most in 15,617 PE files on one machine was 20, so the limit is 24. Linux programs have about 30, and the C library of Debian has 60, so the limit for ELF is 64. With the limit for Windows, nearly every Linux program would be unusual. Object files have no limit at all, because a compiler can put each function into a section of its own.

Measuring ordinary files first is the way to find such numbers. A rule that fires for most of them says nothing about the one you are looking at.

### Risk Level Classification

The total score maps to a risk level through simple threshold comparison:

```rust
const BENIGN_MAX: u32 = 15;
const LOW_MAX: u32 = 35;
const MEDIUM_MAX: u32 = 55;
const HIGH_MAX: u32 = 75;
```

Score 0-15 is BENIGN. 16-35 is LOW. 36-55 is MEDIUM. 56-75 is HIGH. 76+ is CRITICAL.

The comparison only happens when all four inputs of the score are there. Each `score_*` function skips what it does not get, so a file that no parser can read collects few points and would end up BENIGN:

```rust
let risk_level = if missing.is_empty() {
    classify_risk(total_score)
} else {
    RiskLevel::Unknown
};
```

The summary then names the missing passes, as in `UNKNOWN risk (score 5/100 without format, imports, entropy)`.

## Building the YARA Scanner

The YARA scanner compiles 14 built-in rules from a string constant and provides a `scan` method:

```rust
rule suspicious_upx_packed {
    meta:
        description = "Detects UPX packed binaries"
        category = "packer"
        severity = "medium"
    strings:
        $upx0 = "UPX0"
        $upx1 = "UPX1"
        $upx_magic = { 55 50 58 21 }
    condition:
        ($upx0 and $upx1) or $upx_magic
}
```

This rule fires if the binary contains both "UPX0" and "UPX1" strings (the UPX section names) OR the UPX magic bytes `0x55 0x50 0x58 0x21` (ASCII "UPX!"). The hex pattern `{ 55 50 58 21 }` matches raw bytes at any offset.

More complex rules combine multiple indicators:

```rust
rule suspicious_process_injection {
    meta:
        description = "Detects potential process injection capabilities"
        category = "injection"
        severity = "critical"
    strings:
        $api1 = "VirtualAllocEx"
        $api2 = "WriteProcessMemory"
        $api3 = "CreateRemoteThread"
        $api4 = "NtUnmapViewOfSection"
    condition:
        ($api1 and $api2 and $api3) or ($api4 and $api2)
}
```

The condition uses boolean logic: either the classic injection chain (all three APIs) OR the process hollowing pair. YARA's strength is expressing these multi-indicator conditions concisely.

### Matching Code

A hex pattern can also describe machine code. `$xor_loop` in `suspicious_obfuscation` matches the loop that decodes hidden data byte by byte, as compilers write it:

```yara
$xor_loop = {
    80 ((30|31|32|33|36|37) ?? | 34 ?? ??)
    (4? | 4? FF C? | 4? 83 C? 01 | 4? 8D ?? 01 | FF C? | 83 C? 01 | 8D ?? 01)
    [0-4] (72 | 75 | 7C | E2) F?
}
```

The first line is `xor byte ptr [register], constant`. The byte after `80` holds the operation and the register: `30` to `37` is XOR, but `38` to `3F` is CMP, and every program that reads text is full of those. The second line adds one to a register, in the different ways compilers do that. `[0-4]` leaves room for a comparison. The last two bytes are a conditional jump, and `F?` is a distance of at most 16 bytes back, so the loop is closed and very short.

## The Upload Route

The HTTP layer bridges the frontend and the engine. The upload handler has two parts. `handle` limits how many uploads run and for how long:

```rust
pub async fn handle(
    State(state): State<AppState>,
    multipart: Result<Multipart, MultipartRejection>,
) -> Result<Json<UploadResponse>, ApiError> {
    let multipart = multipart.map_err(|e| ApiError::InvalidRequest {
        reason: e.body_text(),
    })?;
    let _slot = state
        .analysis_slots
        .acquire()
        .await
        .expect("the analysis slots are never closed");
    let limit = Duration::from_secs(state.config.analysis_timeout);

    tokio::time::timeout(limit, process(&state, multipart))
        .await
        // ... turn a timeout into ApiError::AnalysisFailed ...
}
```

`process` receives the file, checks the SHA-256 cache, and dispatches analysis:

```rust
let max_bytes = state.config.max_upload_size;
let data = extract_file(&mut multipart)
    .await
    .map_err(|e| upload_error(&e, max_bytes))?
    .ok_or(ApiError::NoFile)?;

if detect_format(&data).is_none() {
    return Err(ApiError::InvalidBinary {
        reason: "The file is not an ELF, PE, or Mach-O executable".to_string(),
    });
}

let sha256 = axumortem_engine::sha256_hex(&data);

if let Some(slug) = queries::find_slug_by_sha256(&state.db, &sha256).await? {
    return Ok(Json(UploadResponse { slug, cached: true }));
}

let file_size = data.len() as i64;
let report = worker::analyze(state.config.analysis_memory_limit, data).await?;

let analysis = NewAnalysis { /* the hash, the size, and the summary in the report */ };
store(state, &analysis, &report.passes).await.map(Json)
```

The order matters. The slot comes before the body, because a waiting upload should not take up memory. The SHA-256 check happens before any analysis work, so a binary that has been seen before is answered immediately. `_slot` is a guard that returns the slot when the function ends, whichever way it ends.

Reading the form can go wrong in two ways, and the client has to know which one it was. `api_router` limits the body to `MAX_UPLOAD_SIZE`, and `upload_error` turns the error for a longer one into 413 `FILE_TOO_LARGE`, with the limit in the message. Everything else is a broken form and becomes 400 `INVALID_REQUEST`. The form also contains the name of the file, but the handler never looks at it.

A request that is not a form at all never becomes a `Multipart`. By default, Axum would answer it by itself, in plain text. Asking for a `Result<Multipart, MultipartRejection>` hands the refusal to the handler, which turns it into the same JSON as every other error.

`find_slug_by_sha256` only finds an analysis with the current `ENGINE_VERSION`. For one with another version the function carries on as for a new file, and at the end `replace_analysis`, which `store` calls, deletes the old row, together with its pass results, before it inserts the new one. The new row takes over the slug, so links to it stay valid.

Someone may be reading the old analysis at that moment, and that takes two queries: one for the row and one for its pass results. The delete and the insert therefore happen in one transaction, and `load` in `routes/analysis.rs` runs its two queries in a `REPEATABLE READ` transaction, in which both see the database as it was at the first. A reader gets either the old analysis or the new one, and never the old row without its results.

### Two Uploads of the Same New File

The whole analysis lies between the search for a stored result and the `INSERT`. Another upload of the same file can get there first in the meantime. Looking again right before the `INSERT` would make the gap smaller, but not close it. Only the database can decide who was first, so the `INSERT` in `replace_analysis` ends like this:

```sql
ON CONFLICT DO NOTHING
RETURNING *
```

If the file is already there, PostgreSQL returns no row and no error. `store` then answers with the analysis that is stored, as if `process` had found it at the start:

```rust
let Some(row) = queries::replace_analysis(&mut tx, analysis).await? else {
    let slug = queries::find_slug_by_sha256(&state.db, &analysis.sha256)
        .await?
        // ... an error if it is not there after all ...
    return Ok(UploadResponse { slug, cached: true });
};
```

### The Worker Process

`worker::analyze` starts the server binary again with `analyze-upload` as its first argument, and `main` hands over to `worker::run`:

```rust
pub fn run(memory_limit: Option<String>) -> anyhow::Result<()> {
    let memory_limit = memory_limit
        .context("missing memory limit")?
        .parse()
        .context("invalid memory limit")?;
    confine(memory_limit).context("failed to confine the analysis process")?;

    let mut data = Vec::new();
    std::io::stdin().lock().read_to_end(&mut data)?;
    let (ctx, report) = AnalysisEngine::new()?.analyze(&data, SAMPLE_NAME);
    drop(data);

    let mut output = std::io::stdout().lock();
    serde_json::to_writer(&mut output, &Report::new(&ctx, &report)?)?;
    output.flush()?;
    Ok(())
}
```

`confine` does three things before the first byte of the file arrives. `setrlimit` with `RLIMIT_DATA` limits the memory, so an allocation beyond the limit fails and ends the process. Writing to `/proc/self/oom_score_adj` makes this process the first one the kernel kills if the whole container runs out of memory, which spares the server. Marking the process as not dumpable keeps a crash from starting the core dump handler of the host.

`Report::new` goes through the outcomes of all six passes. A pass with a result becomes a `PassResult`, and one without becomes a `FailedPass` with the start of the error message. `api_name` translates internal pass names to API-friendly names (e.g., "disasm" becomes "disassembly"). A result above `MAX_RESULT_BYTES` is a failed pass as well. If all of them together are still too large, the largest go first:

```rust
while passes.iter().map(PassResult::size).sum::<usize>() > MAX_ANALYSIS_BYTES
    && let Some(largest) = (0..passes.len()).max_by_key(|&index| passes[index].size())
{
    failed_passes.push(passes.remove(largest).into_failed());
}
```

The score and the risk level were computed before that, from everything the passes had found. They are fields of the report itself, so they reach the page even when a result does not.

The results are `Box<RawValue>`, which is JSON that `serde_json` has checked but not taken apart. They stay in this form from the worker to the database column and back out to the client.

### Sending an Analysis

`get_by_slug` takes one of two response slots, loads the analysis, and answers with it. A guard in the handler would give the slot back too early. The handler is done as soon as it returns the answer, and that is when the slow part begins: the bytes wait in memory until the client has read them. So the slot moves into the owner of the bytes:

```rust
struct SlottedJson {
    json: Vec<u8>,
    _slot: OwnedSemaphorePermit,
}

let body = SlottedJson { json: serde_json::to_vec(analysis)?, _slot: slot };
Ok(([(CONTENT_TYPE, JSON_TYPE)], Bytes::from_owner(body)).into_response())
```

`Bytes::from_owner` keeps the struct alive as long as anyone holds a part of the bytes. When the server has written the last of them, or the client hangs up, the struct is dropped, and with it the memory and the slot.

## Testing Strategy

### Unit Tests

Each pass has its own test suite. The `FormatPass` tests use fixture binaries (real ELF executables compiled for testing):

```rust
fn load_fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR"),
    );
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!("fixture {path}: {e}")
    })
}

#[test]
fn parse_elf_basic_metadata() {
    let data = load_fixture("hello_elf");
    let result = formats::parse_format(&data).unwrap();

    assert_eq!(result.format, BinaryFormat::Elf);
    assert_eq!(result.architecture, Architecture::X86_64);
    assert_eq!(result.bits, 64);
    assert_eq!(result.endianness, Endianness::Little);
    assert!(result.entry_point > 0);
    assert!(result.is_pie);
    assert!(!result.is_stripped);
}
```

### PassManager Tests

The pass system itself has tests for dependency ordering, failure handling, and cycle detection using mock passes:

```rust
#[test]
fn topological_sort_respects_dependencies() {
    let log = Arc::new(Mutex::new(Vec::new()));

    let passes: Vec<Box<dyn AnalysisPass>> = vec![
        Box::new(MockPass { name: "c", deps: vec!["b"], /* ... */ }),
        Box::new(MockPass { name: "a", deps: vec![], /* ... */ }),
        Box::new(MockPass { name: "b", deps: vec!["a"], /* ... */ }),
    ];

    let manager = PassManager::new(passes);
    let mut ctx = make_ctx();
    let report = manager.run_all(&mut ctx);

    let execution_order = log.lock().unwrap().clone();
    assert_eq!(execution_order, vec!["a", "b", "c"]);
    assert!(report.all_succeeded());
}

#[test]
#[should_panic(expected = "cycle detected")]
fn detects_cycle() {
    let passes: Vec<Box<dyn AnalysisPass>> = vec![
        Box::new(MockPass { name: "a", deps: vec!["b"], /* ... */ }),
        Box::new(MockPass { name: "b", deps: vec!["a"], /* ... */ }),
    ];
    let _manager = PassManager::new(passes);
}
```

The cycle detection test verifies that the topological sort panics at construction time (not at analysis time) when passes declare circular dependencies.

### Tests in Both Directions

A detection rule needs a file that it must report and a file that it must not. `tests/formats.rs` analyzes small files that a compiler and a linker wrote, and expects no entry point, packing, or section findings for any of them but one, a DLL with TLS callbacks. Then it moves the entry point of one of these files and expects the finding, with the section in the evidence.

The tests in `yara.rs` compare the complete list of rules that match. An assertion like "contains the rule I expect" would not notice that three other rules fire as well.

Scoring is tested against its limits. `every_category_stops_at_its_maximum` in `threat.rs` hands in more evidence than a category can count, and expects 20, 15, or 10 points and a total of 100.

### Hostile Input Tests

`tests/hostile_input.rs` builds files that lie about themselves, a few bytes at a time: a bind instruction that asks for 2^40 repeats, an export tree that points back at its root, 400 sections that each cover the whole file. A parser that believes them does not fail an assertion. It hangs the test or kills it, so half of what each test checks is that it finishes.

`tests/worker.rs` in the server crate runs the built binary the way the server does. One test sends it a PE whose import table expands to 1.5 billion entries and expects the process to end at its memory limit.

The other end, where the server deals with a worker that misbehaves, is tested the other way around. The unit tests in `src/worker.rs` hand `supervise` a shell script in the place of the worker. A script crashes, hangs, or reports its environment on command, while a real analysis does none of that reliably. The test for the hanging one keeps a pipe that the script has open. When the request is dropped, the pipe has to close, and it only does so once the process is gone.

All fixtures but `hello_elf` and its stripped copy can be rebuilt. `tests/fixtures/src/build.sh` compiles them from the C sources next to it, and packs `hello_elf` with UPX.

### Running Tests

```bash
cd backend
cargo test
```

For a specific pass:

```bash
cargo test -p axumortem-engine --lib passes::entropy
```

Thirteen tests of the server need PostgreSQL and are ignored unless you ask for them. Six check queries, a migration, and the two routes. The other seven are in `tests/server.rs`. They start the built server and send it real requests: the same file eight times at once, spread over two servers, two files whose hashes start alike, or an upload that is interrupted by SIGTERM. `sqlx::test` gives each test a database of its own and removes it when the test has passed, so the server of the development stack will do:

```bash
docker compose -f ../dev.compose.yml up -d postgres
DATABASE_URL=postgres://axumortem:axumortem@localhost:46321/axumortem \
  cargo test -p axumortem -- --ignored
```

The frontend has tests as well:

```bash
cd frontend
pnpm install
pnpm test
```

They open a page of the real app with `openPage` from `src/testing/app.tsx` and replace nothing but the network, so the interceptor, the Zod schemas, and the retries run as they do in a browser. `vite.config.test.ts` starts the development server in front of a stub backend and checks which path arrives there.

## Common Implementation Pitfalls

**Parsing untrusted files in the server process.** On an async task, the analysis starves the Tokio runtime, and other requests (health checks, cached retrievals) hang until it completes. On a blocking thread they keep running, but a stack overflow or a failed allocation still ends the whole server. Work on hostile input belongs in a process that can be thrown away.

**Believing a number in the file.** A count is a wish of whoever wrote the file. Loop over the bytes that are there (`chunks_exact`, `take_while`), not from zero to the count, and do not reserve memory for a length before you have checked it against the file size.

**Not capping disassembly limits.** Without `MAX_FUNCTIONS` and `MAX_INSTRUCTIONS`, a binary with many small functions (or worse, obfuscated code that looks like infinite functions) would cause the analyzer to run indefinitely. Caps make worst-case analysis time bounded.

**Treating `None` results as errors.** If `ImportPass` fails, `ThreatPass` should still compute a partial threat score using whatever data is available. The `Option<T>` pattern in the context makes this natural — scoring functions accept `Option<&ImportResult>` and skip import-based scoring if it's `None`. The opposite mistake is just as bad: a partial score must not turn into a verdict, which is why the risk level becomes `Unknown`.

**Trusting section boundaries.** A malicious binary can declare section sizes that extend past the end of the file. `file_range` in `formats/mod.rs` returns an empty slice when `offset + size` overflows or exceeds the file length.

## Debugging Tips

**A tab has no data:** Look at `failed_passes` in the API response, or at the list on the overview tab. The message of each failed pass tells you what went wrong. The usual cause is a truncated or malformed file.

**An upload fails with `ANALYSIS_FAILED`:** The worker process died or ran out of time. It writes to the log of the backend container: the last `pass completed` line shows how far it got, and `memory allocation of ... bytes failed` means that it hit its limit. You can run the worker by hand, with the limit in bytes and the file on standard input:

```bash
docker compose exec -T backend axumortem analyze-upload 402653184 < sample.exe > report.json
```

**A request fails with `INTERNAL`:** The answer does not say why, because the reason can contain names of tables, files, and hosts. The log of the backend has it:

```bash
docker compose logs backend | grep "request failed"
```

`UNAVAILABLE` is the same for a database that is gone or hangs. Its line in the log begins with `the database does not answer`.

**Threat score seems wrong:** Inspect the `categories` array in the `ThreatResult`. Each category shows its individual score, max, and the specific rules that fired with evidence strings. Compare the evidence against the binary to verify correctness.

**Disassembly is empty for x86 binary:** Check that the entry point address maps to a valid section or segment with execute permissions. If the entry point is in a non-executable section (an anomaly itself), the disassembler can't find the code.

**YARA rules not matching:** Verify the strings actually exist in the binary. Use `strings` (Unix tool, with `-el` for UTF-16) or a hex editor to confirm. YARA string matching is case-sensitive by default and only looks for ASCII — `"VirtualAllocEx"` won't match `"virtualallocex"`, and `"schtasks"` won't match the UTF-16 form in a .NET program. The modifiers `nocase` and `wide` change that.

**A changed rule has no effect on a known file:** The server returned the stored analysis. Raise `ENGINE_VERSION` in `lib.rs` and upload the file again.

## Next Steps

Continue to [04 - Challenges](04-CHALLENGES.md) for extension ideas ranging from adding new analysis passes to building a distributed analysis cluster.
