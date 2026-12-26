# Binary Analysis Tool: Concepts

This module covers the security fundamentals behind static binary analysis. Every concept here maps directly to a component in AXUMORTEM's analysis pipeline.

## Binary Executable Formats

### What They Are

Every compiled program is stored as a binary executable in a format that tells the operating system how to load it into memory and start executing. The three dominant formats are:

- **ELF** (Executable and Linkable Format) — Linux, BSD, most Unix systems
- **PE** (Portable Executable) — Windows
- **Mach-O** (Mach Object) — macOS, iOS

These aren't just "containers for machine code." They're structured metadata that describes memory layout, dynamic library dependencies, symbol tables, relocation info, and security properties. Every field in these headers is something an analyst can use to determine whether a binary is legitimate.

### Why They Matter

Understanding binary formats is foundational because every other analysis technique depends on correctly parsing the format first. If you can't find the `.text` section, you can't disassemble. If you can't parse the import table, you can't flag suspicious API usage. If you can't identify sections, you can't calculate per-section entropy.

**The ELF format** uses a layered structure:

```
+------------------+
| ELF Header       |  Magic bytes (7f 45 4c 46), architecture, entry point
+------------------+
| Program Headers  |  Segments — what the kernel loads into memory
+------------------+
| .text            |  Executable code
| .rodata          |  Read-only data (strings, constants)
| .data            |  Initialized writable data
| .bss             |  Uninitialized data (zero-filled at load)
| .symtab          |  Symbol table (function/variable names)
| .strtab          |  String table (names referenced by symbols)
| .dynamic         |  Dynamic linking information
| .got / .plt      |  Global offset table / procedure linkage table
+------------------+
| Section Headers  |  Metadata about each section
+------------------+
```

**The PE format** is Windows-specific and more complex:

```
+------------------+
| DOS Header       |  Legacy MS-DOS stub (the "MZ" signature)
+------------------+
| PE Signature     |  "PE\0\0" (50 45 00 00)
+------------------+
| COFF Header      |  Machine type, number of sections, timestamp
+------------------+
| Optional Header  |  Entry point, image base, subsystem, data directories
+------------------+
| Section Table    |  .text, .rdata, .data, .rsrc, .reloc
+------------------+
| Sections         |  Actual code and data
+------------------+
```

PE binaries carry extra metadata that ELF doesn't: a rich header (compiler fingerprint), TLS callback table (code that runs before `main`), and a data directory pointing to imports, exports, debug info, and more. Malware authors abuse TLS callbacks to run anti-debugging code before the debugger's breakpoint at the entry point even triggers.

**The Mach-O format** describes everything through load commands: segments and their sections, the libraries to load, the entry point, and the code signature. A *universal* Mach-O is a small wrapper around several complete executables, one for each architecture. Offsets inside such a slice count from the start of the slice, not from the start of the file. AXUMORTEM analyzes the first slice it can parse and reports the same imports, sections, and code as for that slice on its own.

### How AXUMORTEM Parses Them

AXUMORTEM uses the `goblin` crate to parse all three formats through a single entry point. The `FormatPass` dispatches to format-specific parsers that extract a unified `FormatResult`:

```rust
pub struct FormatResult {
    pub format: BinaryFormat,
    pub architecture: Architecture,
    pub bits: u8,
    pub endianness: Endianness,
    pub entry_point: u64,
    pub is_stripped: bool,
    pub is_pie: bool,
    pub has_debug_info: bool,
    pub sections: Vec<SectionInfo>,
    pub segments: Vec<SegmentInfo>,
    pub anomalies: Vec<FormatAnomaly>,
    pub pe_info: Option<PeInfo>,
    pub elf_info: Option<ElfInfo>,
    pub macho_info: Option<MachOInfo>,
    pub function_hints: Vec<u64>,
}
```

Format-specific details go into their own optional structs (`PeInfo`, `ElfInfo`, `MachOInfo`), while common properties like sections and segments use the same types across all formats.

### Anomaly Detection

The format parser doesn't just extract data, it flags structural problems. Each anomaly is a specific enum variant:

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

An entry point in the last section is suspicious because packers (UPX, Themida, ASPack) unpack code at runtime and jump to the original entry point, which they store in the final section. Legitimate compilers put the entry point in `.text`, which is almost never the last section.

A shared library or an object file usually has no entry point, and its header says 0. AXUMORTEM reports nothing about it. It also takes only sections into account that are loaded into memory. The others, such as `.symtab` or `.comment`, have the address 0 as well, and would otherwise seem to contain the missing entry point. In a Mach-O file, the section with the code is called `__text`.

A malformed table can be deliberate, because the operating system never notices it. Linux loads a program by its program headers and ignores the section headers, so a program whose section header offset points nowhere still runs, while a strict parser gives up on it. AXUMORTEM parses such a file again without the tables that loading does not depend on (the section headers of an ELF, the certificate and debug directories of a PE), analyzes the rest, and reports `MalformedTable`.

### Hardening Flags

For an ELF file, the headers tab shows which protections it was linked with:

| Flag | Read from | Meaning |
|------|-----------|---------|
| PIE | The type `DYN`, together with an interpreter or the flag `DF_1_PIE` | The program can be loaded at a random address. A static PIE has the flag and no interpreter. A shared library has the same type, but as a rule neither of the two |
| RELRO | A `PT_GNU_RELRO` header, and BIND NOW | The loader fills in the tables of addresses that the program jumps through, and then makes them read-only. Without BIND NOW, it looks up each function at its first call, so the table of function addresses has to stay writable. That is PARTIAL RELRO, and an attacker who can write to memory can redirect a call |
| BIND NOW | `DT_BIND_NOW`, `DF_BIND_NOW`, or `DF_1_NOW` | All functions are looked up when the program starts |
| NX STACK | The permissions of the `PT_GNU_STACK` header | EXEC means that code on the stack can run. If the header is missing, Linux allows that for 32-bit x86 and ARM programs, and not for x86_64 and AArch64 ones |

### Real-World Example: Stuxnet

Stuxnet (2010) targeted Iranian nuclear centrifuges. Symantec took it apart, and [its dossier](https://docs.broadcom.com/doc/security-response-w32-stuxnet-dossier-11-en) shows how little the metadata of a file proves:

- **Signature.** The drivers were signed with certificates of Realtek and JMicron, which the attackers had got hold of.
- **Name.** Step 7, the engineering software from Siemens, talks to the controllers through a library called `s7otbxdx.dll`. Stuxnet renamed that file and put its own in its place.
- **Exports.** The replacement has all 109 exports of the original. It passes 93 of them on and handles the other 16 itself, among them the ones that read and write the code on a controller. That way it can change the code and hide the change.
- **Timestamp.** In the earliest known version, the compile timestamps of most files lie [around the year 2001](https://nsarchive.gwu.edu/sites/default/files/documents/2700175/Document-88.pdf). Symantec calls them unreliable.

### Common Pitfalls

**Trusting the section name.** Section names are advisory, not enforced. Malware routinely names packed code sections `.text` or `.code` to look normal. AXUMORTEM checks entropy and permissions rather than relying on names alone.

**Reading too much into a stripped binary.** Without a symbol table you lose the names of the functions, and the disassembler loses most of its starting points. That says nothing about intent, because release builds are commonly stripped. AXUMORTEM lists `StrippedBinary` among the anomalies and gives no points for it.

## Entropy Analysis

### What It Is

Shannon entropy measures the randomness of data. For binary analysis, entropy tells you what kind of data is in each section: English text sits around 4.5 bits/byte, compiled native code around 6, and compressed or encrypted data close to the theoretical maximum of 8 bits/byte.

The formula calculates how "surprising" each byte is on average:

```
H = -Σ p(x) * log₂(p(x))    for each possible byte value (0-255)
```

If every byte value appears equally often (perfectly random), entropy is 8.0. If only one byte value appears (all zeros), entropy is 0.0.

### Why It Matters

Packing and encryption are the two most common ways malware authors hide their payloads. A packed binary compresses the real code and includes a small unpacker stub that decompresses everything at runtime. An encrypted binary does the same thing but with encryption. Both techniques produce sections with entropy above 7.0 — and that's a dead giveaway during triage.

AXUMORTEM classifies entropy into five levels:

```
Plaintext    : < 3.5    (padding, tables, sparse data)
Native Code  : < 6.8    (compiled x86/x64/ARM instructions)
Compressed   : < 7.0    (code mixed with compressed data)
Packed       : < 7.2    (short packed sections)
Encrypted    : >= 7.2   (packed, compressed, or encrypted payloads)
```

The upper end of the native code band comes from measurement: in 1,129 programs of a Linux system with more than 20 KB of code each, the entropy of `.text` ranges from 5.4 to 6.7 with a median of 6.2. The names of the bands above it are a rule of thumb. The output of `zlib` measures 7.97 or more, just like encrypted data, so entropy shows that something is hidden but not how.

### Packer Detection

Entropy alone isn't enough. AXUMORTEM combines multiple signals to detect packing:

**Known section names.** Packers leave fingerprints in section names:

```rust
const PACKER_SECTION_NAMES: &[(&str, &str)] = &[
    ("UPX0", "UPX"),
    ("UPX1", "UPX"),
    // ...
    (".MPRESS1", "MPRESS"),
    (".MPRESS2", "MPRESS"),
    (".aspack", "ASPack"),
    // ... 19 names of 8 packers in total
];
```

The table is in `formats/mod.rs`, and two passes look names up in it. The format pass reports a match as the anomaly `SuspiciousSectionName`, and the entropy pass names the packer.

**Packer headers.** A Linux program packed with UPX has no section headers left, so there are no names to compare. What remains is the magic `UPX!` that UPX writes right behind the program headers. AXUMORTEM looks for it in the first 4,096 bytes, and only counts it when the file also has a high-entropy region, because any program may mention the name of a packer. In files without usable sections it measures and disassembles the segments that the system loads instead, listed with the number of their program header as `LOAD[0]` or `LOAD[1]`.

**Virtual-to-raw size ratio.** Packers allocate large virtual memory regions but store minimal data on disk (the compressed payload). A ratio above 10:1 is suspicious.

**Code that is not in the file.** UPX gives a Windows program a section `UPX0` that is executable but empty on disk, and unpacks the program into it. For data, the same thing is normal: `.bss` holds the variables that start as zero, so every compiler leaves its contents out of the file. AXUMORTEM therefore only flags executable sections, and only if the file contains other code that could fill them. A separate debug file, such as a dSYM on macOS, lists all sections of its program and contains none of the code.

**Signatures in strings.** Names such as `UPX!` or `.MPRESS1` anywhere in the file add points as well. They do not set "packing detected", because the unpacker of an antivirus program contains the same names.

**PUSHAD at entry point.** UPX and many other packers begin with `PUSHAD` (opcode `0x60`) to save all registers before the unpacking routine. AXUMORTEM checks the first byte at the entry point offset.

**RWX sections.** Legitimate binaries almost never have sections that are readable, writable, AND executable. Packers need RWX because they write decompressed code into the same section they execute from.

### Real-World Example: WannaCry

The WannaCry ransomware (May 2017) infected over 200,000 systems across 150 countries. The program that encrypts the files carries its tools and the ransom message in its resource section, as [a ZIP archive protected with the password `WNcry@2ol7`](https://www.microsoft.com/en-us/security/blog/2017/05/12/wannacrypt-ransomware-worm-targets-out-of-date-systems/). Data like that comes close to 8 bits per byte, so it stands out next to ordinary code.

Entropy tells you where the hidden data is, not what it is. Finding that out is often easier than it sounds, because the program has to unpack the data without help. WannaCry has the password [hard-coded](https://www.elastic.co/blog/wcrywanacry-ransomware-technical-analysis).

### Real-World Example: NotPetya

NotPetya (June 2017) caused an estimated $10 billion in damages globally. The wiper disguised as ransomware was distributed through the update system of M.E.Doc, a Ukrainian tax software. Entropy helps with one half of this attack and not with the other.

The wiper is a DLL with [three programs in its resource section, compressed with zlib](https://blog.talosintelligence.com/worldwide-ransomware-variant/): two builds of a password collector based on Mimikatz, and PsExec, an administration tool from Microsoft. Compressed data is exactly what entropy finds.

[The backdoor in M.E.Doc](https://www.eset.com/blog/en/business-topics/prevention-and-awareness/analysis-of-telebots-cunning-backdoor) that opened the way was one additional class in a .NET DLL of 5 MB, among a lot of legitimate code. That is too little to move the entropy of the file, but it shows as soon as you put the list of classes next to that of a clean version.

## Import and API Analysis

### What It Is

When a binary calls operating system functions (opening files, allocating memory, creating network connections), it lists those functions in its import table. The import table is a map from library names to function names that the dynamic linker resolves at load time.

An ELF file has two separate lists instead: the libraries it needs, and the symbols it is missing. The loader takes each symbol from the first library that has it. The imports tab therefore shows all symbols of a Linux program in one group, called ANY LIBRARY. The libraries are on the headers tab.

Certain API combinations are essentially a signature for specific attack techniques. `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` is process injection. `NtUnmapViewOfSection` + `SetThreadContext` is process hollowing. These combinations appear in nearly every piece of Windows malware that uses those techniques.

### Suspicious API Definitions

AXUMORTEM maintains a database of suspicious APIs, each tagged with a technique category and MITRE ATT&CK ID:

```rust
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
        name: "NtUnmapViewOfSection",
        tag: "hollowing",
        mitre_id: "T1055.012",
    },
    SuspiciousApiDef {
        name: "IsDebuggerPresent",
        tag: "anti-debug",
        mitre_id: "T1622",
    },
    // ... 22 suspicious APIs total
];
```

The comparison allows for the way each platform spells its names. Windows appends `A` or `W` to functions that take text, so `RegSetValueExW` counts as `RegSetValueEx`. Mach-O puts an underscore in front of every C symbol, so `_dlopen` counts as `dlopen`.

The system also detects 15 suspicious API *combinations* — groups of imports that together indicate a specific technique. A binary importing `VirtualAllocEx` alone is suspicious. A binary importing `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` together is almost certainly doing process injection.

### Linux-Specific Analysis

Import analysis isn't Windows-only. AXUMORTEM flags Linux-specific indicators:

- `ptrace` — process injection on Linux (T1055.008). Debuggers need it too
- `mmap` + `mprotect` — runtime code generation or injection
- `dlopen` + `dlsym` — loading code at run time (T1129). Programs with plugins do the same, so this alone means little
- `connect` + `dup2` + any `exec*` — reverse shell: open a connection, make it the standard input and output, start a shell (T1059.004)
- `socket` + `connect` + `inet_pton` or `inet_addr` — connection to an address stored in the binary
- `socket` + `bind` + `listen` + `accept` — network listener (potential backdoor)

The import table names the functions, not their arguments. Whether `ptrace` attaches to another process (`PTRACE_ATTACH`) and whether `mprotect` makes memory executable (`PROT_EXEC`) is only visible in the code that calls them.

### Real-World Example: Mirai Botnet

The Mirai botnet (2016) consisted of routers, cameras, and video recorders. A bot cannot count on finding the right C library on such a device, so Mirai's bots are linked statically: every library function they need is part of the file. A program like that has no import table. The imports tab stays empty, and no combination can match.

That is the normal case for Linux malware. In [a study of 10,548 samples](https://www.s3.eurecom.fr/docs/oakland18_cozzi.pdf), more than 80% were statically linked.

The harmless lookalike in `test-specimens` shows what changes. Compile it both ways on Linux and upload both files:

```bash
gcc -w -o beacon_dynamic test-specimens/suspicious_beacon.c
gcc -w -static -o beacon_static test-specimens/suspicious_beacon.c
```

With GCC 14 on Debian 13, the results are:

| | `beacon_dynamic` | `beacon_static` |
|---|---|---|
| Imports | 23 | 0 |
| Strings | 144 | 7,352 |
| Threat score | 37, MEDIUM | 30, LOW |

The two programs do the same. The static one loses the 10 points for `socket` + `connect` + `inet_pton`, and gets 3 back because the C library inside it mentions `dlopen`. All points for strings and YARA rules stay.

So an empty import table does not mean that a program is harmless, only that you have to look elsewhere. The addresses, commands, and paths are in the strings tab either way. So are the names of the functions, listed with the section `.strtab`, as long as the symbol table is there. In the study, only 24% of the static samples were stripped.

### Common Pitfalls

**Looking at imports in isolation.** `VirtualAlloc` is one of the most commonly used Windows APIs — every large application calls it. Only the combination with `WriteProcessMemory` and `CreateRemoteThread` is suspicious. AXUMORTEM's combination detection avoids this false-positive trap.

**Forgetting about dynamic resolution.** Malware frequently avoids static imports by using `GetProcAddress` or `dlsym` to resolve APIs at runtime. The import table looks clean, but string analysis reveals the API names embedded in the binary. This is why AXUMORTEM's string pass works alongside import analysis.

## String Analysis

### What It Is

Strings are the quickest intelligence you can extract from a binary. File paths reveal targets. URLs reveal C2 servers. Registry keys reveal persistence mechanisms. Shell commands reveal post-exploitation behavior. Even debug artifacts can reveal the developer's build environment.

AXUMORTEM extracts strings in multiple encodings (ASCII, UTF-16LE) and classifies them into 14 categories:

```rust
pub enum StringCategory {
    Url,              // http://, https://, ftp://
    IpAddress,        // IPv4 addresses
    FilePath,         // /etc/passwd, C:\Windows\System32
    RegistryKey,      // HKEY_LOCAL_MACHINE\...
    ShellCommand,     // cmd.exe /c, powershell, /bin/bash
    CryptoWallet,     // Bitcoin, Ethereum addresses
    Email,            // user@domain.com
    SuspiciousApi,    // Names from SUSPICIOUS_APIS, imported or not
    PackerSignature,  // UPX!, .themida, .MPRESS
    DebugArtifact,    // /rustc/, .pdb, DWARF
    AntiAnalysis,     // VMware, VirtualBox, Sandboxie, x64dbg
    PersistencePath,  // CurrentVersion\Run, crontab, systemd
    EncodedData,      // Base64-encoded blobs (min 20 chars)
    Generic,          // Everything else
}
```

Seven of these categories are flagged as suspicious, and each of them can add points to the threat score: `SuspiciousApi`, `PackerSignature`, `AntiAnalysis`, `PersistencePath`, `EncodedData`, `ShellCommand`, and `CryptoWallet`.

### UTF-16LE Extraction

Windows binaries frequently store strings in UTF-16LE encoding (two bytes per character, little-endian). A URL like `http://evil.com` stored in UTF-16LE looks like `h\x00t\x00t\x00p\x00:\x00/\x00/\x00e\x00v\x00i\x00l\x00.\x00c\x00o\x00m\x00` in a hex dump. If you only scan for ASCII strings, you miss half the intelligence in a PE binary. AXUMORTEM scans both encodings, and it looks for UTF-16LE at every offset, because nothing forces a string to start at an even one.

### Base64 Detection

Malware encodes payloads, commands, and URLs in Base64 to evade simple string matching. AXUMORTEM flags strings of at least 20 Base64 characters. A name like `getUserPreferencesForKey` consists of nothing but Base64 characters too, so three more things have to hold: the length is a multiple of four, there are both upper and lower case letters, and there is a digit, a `+`, a `/`, or padding.

The threat score specifically looks for `TVqQ`, `TVpQ`, `TVoA`, and `TVpB` prefixes — these are the Base64 encodings of the "MZ" PE header signature, indicating an embedded executable hidden inside a Base64 blob.

### Names Inside Other Words

A name only identifies something if nothing else contains it. `vbox` looks like a sign of VirtualBox, but it is also part of Qt's `QVBoxLayout` and GTK's `gtk_vbox_new`. `xen` is part of `glGetTexEnvfv`, and `MPRESS` of `COMPRESSED`. Of the 2,262 programs of a Linux system, 225 contain `vbox` or `xen` and never mention a virtual machine. AXUMORTEM looks for names that stand for one thing only, such as `VBoxGuest`, `XenBus`, or `.MPRESS`, and for `VBOX` in capitals, which is how the firmware of a VirtualBox machine spells it.

Addresses have the same trap. `.ru` is on the list of suspicious top-level domains, and `https://www.rust-lang.org/` contains it. The threat pass therefore cuts the host out of a URL and looks at the end of it.

### How Many Strings Are Kept

A 50 MB file can hold millions of strings, more than the database and the page can handle. The statistics and the threat score cover every one of them, but only about 8 MB are stored, with at most 4,096 characters of each string. Suspicious strings and URLs are the last to be dropped, and long strings are kept in preference to short ones. The first string of each category and the first one behind each scoring rule are never dropped, so a file cannot hide its evidence behind padding. The strings tab shows how many are listed out of the total.

### Real-World Example: SUNBURST

SUNBURST, the backdoor in the SolarWinds Orion update (December 2020), shows how a program hides its strings. Before it does anything, it looks for tools such as Wireshark and WinDbg among the running processes. Searching the file for `wireshark` finds nothing, because [it contains only hashes of the names](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor). The backdoor hashes the name of every running process and compares the numbers.

The strings that it cannot replace by a hash are [compressed and encoded in Base64](https://www.microsoft.com/en-us/security/blog/2020/12/18/analyzing-solorigate-the-compromised-dll-file-that-started-a-sophisticated-cyberattack-and-how-microsoft-defender-helps-protect/). Compressed with DEFLATE and encoded, the query `Select * From Win32_SystemDriver` turns into `C07NSU0uUdBScCvKz1UIz8wzNooPriwuSc11KcosSy0CAA==`. AXUMORTEM does not decode such a string, but it marks it as `EncodedData`, so you know where to start.

## YARA Rules

### What They Are

YARA is a pattern matching engine designed for malware identification. A YARA rule defines a set of string patterns and a boolean condition. If the condition matches, the rule fires. YARA rules are the industry standard for sharing malware signatures — threat intelligence feeds, antivirus engines, and EDR products all use YARA.

A rule has three parts: metadata (description, severity), strings (patterns to search for), and a condition (boolean logic combining those patterns):

```yara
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

This rule fires if the binary contains the classic process injection trio (`VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`) OR the process hollowing pair (`NtUnmapViewOfSection` + `WriteProcessMemory`).

### AXUMORTEM's Built-In Rules

AXUMORTEM ships with 14 YARA rules covering major malware categories:

| Rule | Category | Severity | What It Detects |
|------|----------|----------|----------------|
| `suspicious_upx_packed` | packer | medium | UPX section names, or the magic `UPX!` |
| `suspicious_anti_debug` | evasion | high | Two debugger APIs such as `IsDebuggerPresent`, or an `int 2dh` check |
| `suspicious_process_injection` | injection | critical | Classic injection API chains |
| `suspicious_keylogger` | spyware | high | Two keyboard APIs such as `GetAsyncKeyState` and `SetWindowsHookEx` |
| `suspicious_crypto_mining` | miner | medium | Stratum pool URLs, or a mining algorithm together with a wallet address |
| `suspicious_persistence` | persistence | high | Run keys, service creation, `schtasks` |
| `suspicious_network_backdoor` | backdoor | critical | `bind`, `listen`, and `accept` together with a shell |
| `suspicious_ransomware` | ransomware | critical | Ransom note wording together with an extension such as `.locked` or an encryption API |
| `suspicious_shellcode` | shellcode | high | NOP sleds, egg hunters |
| `suspicious_obfuscation` | obfuscation | medium | Loops that XOR bytes with a constant, the Base64 alphabet |
| `suspicious_linux_anti_debug` | evasion | high | `TracerPid`, or `/proc/self/status` together with `/proc/self/maps` |
| `suspicious_linux_persistence` | persistence | high | Two of cron, `init.d`, systemd, `.bashrc`, and the like |
| `suspicious_c2_endpoints` | c2 | high | Two paths such as `/gate.php` and `/beacon` |
| `suspicious_credential_access` | credential-access | high | `/etc/shadow`, or `/etc/passwd` together with SSH, Kerberos, or GnuPG files |

### Patterns That Match by Chance

A few bytes are not evidence. `int 2dh` is an instruction that behaves differently under a debugger, but it is only two bytes long, `CD 2D`, and those two bytes occur in 217 of the 2,262 programs of a Linux system. The rule asks for a little more, because Windows reads `eax` when the instruction runs and a working check has to set it first:

```yara
$int2d = { (31 | 33) C0 CD 2D }
```

`31 C0` and `33 C0` are the two ways to write `xor eax, eax`. None of the 2,262 programs contains this pattern.

A NOP sled has the opposite problem, because long rows of NOPs are common. Compilers put them in front of a function that has to start at a multiple of 16, 32, or 64 bytes. The longest gap they can fill that way is 63 bytes, so the rule asks for 64 NOPs in a row.

Text is written in many ways. `nocase` ignores upper and lower case, and `wide` also finds the UTF-16 form that is common in Windows programs:

```yara
$ransom2 = "bitcoin" ascii wide nocase
```

Sentences also vary in their wording. No list of fixed strings covers every ransom note, and a single word is too little evidence: 150 of the 2,262 programs contain `decrypt`. The ransomware rule therefore looks for what a note says next to that word. The reader has to pay, or gets one file back for free:

```yara
$ransom4 = /(buy|pay|payment|purchase) [a-z ]{0,20}decrypt/ ascii wide nocase
$ransom5 = /decrypt[a-z0-9 ,]{0,30} (for free|(buy|pay|purchase|send) )/ ascii wide nocase
```

The space behind `send)` matters. Without it, the second pattern would also match `decrypted payload`, a phrase from the messages of a Wi-Fi client. And the phrases only count in a file that also contains an extension such as `.locked` or an encryption API. None of the 2,262 programs has both.

The names of functions get neither `nocase` nor `wide`, because a symbol table has only one spelling for them. There the risk is a name inside another one, and `fullword` keeps `bind` from matching `bindtextdomain`.

### How YARA-X Differs from Classic YARA

AXUMORTEM uses `yara-x` (the Rust rewrite of YARA) rather than the original C implementation. [Most existing rules](https://virustotal.github.io/yara-x/docs/writing_rules/differences-with-yara/) work with it without changes. It is stricter about the syntax of a rule, has better error messages, and is called from Rust without FFI overhead.

`AnalysisEngine::new()` compiles the rules, so a mistake in one of them shows up before any file is analyzed, and one engine can scan any number of files with them. The server creates an engine for each upload, because each upload is analyzed in a process of its own.

### Real-World Example: Flame (sKyWIper)

Flame (discovered May 2012) was one of the most complex pieces of malware ever found: almost 20 MB of modules when fully deployed, with a Lua virtual machine, several compression libraries, and an SQLite database engine inside. It had been in use for two years when Kaspersky [came across it](https://securelist.com/the-flame-questions-and-answers/34344/), while looking for a different piece of malware on behalf of the International Telecommunication Union.

A YARA rule for a family like this one can only be written once someone has found the first sample. From then on, it finds the others. The built-in rules above describe techniques instead of families, so they can match a program that nobody has seen before. In return, they also match some harmless ones.

## Disassembly and Control Flow Graphs

### What It Is

Disassembly converts raw machine code bytes back into human-readable assembly instructions. A control flow graph (CFG) maps how execution flows between basic blocks — sequences of instructions with a single entry point and a single exit point.

AXUMORTEM uses the `iced-x86` crate to disassemble x86 and x86_64 binaries. Starting from the entry point and the function addresses in the symbol or export table, it uses recursive descent disassembly: follow each instruction, and when you hit a branch, add both targets to the worklist.

```
Basic Block: 0x401000 - 0x40100F
┌────────────────────────────────────────┐
│ push rbp                               │
│ mov rbp, rsp                           │
│ sub rsp, 0x20                          │
│ cmp dword [rbp-4], 0                   │
│ jne 0x401020                           │
└──────────┬────────────────┬────────────┘
           │ (false)        │ (true)
           v                v
┌──────────────────┐  ┌──────────────────┐
│ Block: 0x401010  │  │ Block: 0x401020  │
│ call 0x402000    │  │ xor eax, eax     │
│ jmp 0x401030     │  │ jmp 0x401030     │
└──────────┬───────┘  └──────────┬───────┘
           │                     │
           v                     v
         ┌───────────────────────────┐
         │ Block: 0x401030           │
         │ leave                     │
         │ ret                       │
         └───────────────────────────┘
```

Each node is a basic block. Each edge represents a possible execution path: conditional branches create two edges (true/false), and unconditional jumps create one. A call does not end a block and has no edge, because execution comes back to the next instruction. The function that it calls gets a graph of its own.

### Why CFGs Matter

CFGs reveal program structure that raw disassembly listings obscure. An analyst looking at a flat list of 10,000 instructions can't easily see that there's a loop checking for a debugger on every iteration, or that a function has 15 error-handling branches but only one success path. The CFG makes these patterns visually obvious.

CFGs are also the foundation for more advanced analysis: dead code detection, loop identification, function similarity scoring, and decompilation all start with CFG construction.

### Limits

AXUMORTEM caps disassembly at 1,000 functions and 50,000 instructions per binary. This prevents analysis from hanging on large binaries (a full Chromium build has millions of instructions). The CFG visualization caps at 500 instructions per function to keep the frontend responsive.

### Real-World Example: Equation Group

In 2016, the Shadow Brokers published a collection of hacking tools and said that it came from the Equation Group, which is widely linked to the NSA. Kaspersky [checked the claim](https://securelist.com/the-equation-giveaway/75812/) by comparing the code with malware of that group that it already knew. Both contain the ciphers RC5 and RC6, and both write them in the same unusual way. Most programs add the constant `0x9E3779B9` at one point of the algorithm. These subtract `0x61C88647`, which has the same result. Kaspersky had only ever seen this in malware from the Equation Group, and found it in more than 300 files of the collection.

The bytes of a function change with the compiler and its settings, and with them every hash of the file. A habit of the programmer survives that, and the disassembly is where you see it.

## Threat Scoring

### What It Is

Threat scoring takes all the individual findings from every analysis pass and produces a single 0-100 score that quantifies the binary's maliciousness. AXUMORTEM scores across eight independent categories, each with a maximum point cap:

```
┌──────────────────────────────────────────────┐
│ Category                 │ Max Points │       │
├──────────────────────────┼────────────┤       │
│ Import/API Analysis      │    20      │       │
│ Entropy Analysis         │    15      │       │
│ Packing Indicators       │    15      │       │
│ String Analysis          │    10      │       │
│ Section Anomalies        │    10      │       │
│ Entry Point Anomalies    │    10      │       │
│ Anti-Analysis Indicators │    10      │       │
│ YARA Signature Matches   │    10      │       │
├──────────────────────────┼────────────┤       │
│ Maximum Total            │   100      │       │
└──────────────────────────────────────────────┘
```

Each category is scored independently and capped at its maximum. A binary that triggers every import rule still gets at most 20 points from imports. This prevents a single noisy category from overwhelming the final score.

### Risk Levels

The total score maps to five risk levels:

| Score Range | Risk Level | Typical Binary |
|-------------|-----------|----------------|
| 0-15 | BENIGN | Standard applications, system utilities |
| 16-35 | LOW | Legitimate tools with some suspicious features |
| 36-55 | MEDIUM | Dual-use tools (Sysinternals, Metasploit modules) |
| 56-75 | HIGH | Likely malicious, strong behavioral indicators |
| 76-100 | CRITICAL | Active malware with multiple confirmed techniques |

The boundaries are defined as constants:

```rust
const BENIGN_MAX: u32 = 15;
const LOW_MAX: u32 = 35;
const MEDIUM_MAX: u32 = 55;
const HIGH_MAX: u32 = 75;
```

The table describes what is typical, not what is certain. Of the 2,262 programs of a Debian system, 2,157 end up in the first band, 90 in the second, and 15 in the third. Among those 15 are `busybox`, `gdb`, `strace`, and QEMU: programs that open shells, attach to other processes, or look at virtual machines because that is their job. The score says what a program could do. Whether it should is up to the analyst.

A low score only means something if every input to it was there. When the format, imports, strings, or entropy could not be read, the level is UNKNOWN and the page lists which passes failed and why. Calling a file BENIGN because it could not be parsed would reward malware for being malformed.

### Evidence-Based Scoring

Every point in the threat score comes with a rule name and a reason. This isn't a black-box "it scored 72." The overview tab names the five rules that weigh most, and the API returns all of them under `passes.threat.categories`. These are the points of `test-specimens/suspicious_beacon`, a harmless program that looks like malware:

```
Import/API Analysis: 10/20
  +10  Linux C2 Connection detected   socket + connect + inet_pton

String Analysis: 9/10
  +3   Suspicious shell commands      Shell command strings found
  +3   Persistence paths              /etc/cron.d/system-updater
  +3   Crypto wallet addresses        BTC/ETH address patterns

Anti-Analysis Indicators: 8/10
  +5   Linux ptrace anti-debug        TracerPid check detected
  +3   /proc/self analysis            Process self-inspection detected

YARA Signature Matches: 10/10
  +5   YARA: suspicious_persistence
  +5   YARA: suspicious_linux_anti_debug
  +5   YARA: suspicious_linux_persistence
  +7   YARA: suspicious_c2_endpoints

Total: 37/100, MEDIUM
```

The YARA rules add up to 22 points, but the category ends at 10.

### MITRE ATT&CK Mapping

Suspicious imports map to MITRE ATT&CK technique IDs. This connects static analysis results to the broader threat intelligence ecosystem. The name and the tactics of each technique are the ones on [attack.mitre.org](https://attack.mitre.org/techniques/enterprise/), so the pill on the overview tab says the same as the page it links to:

- **T1003** — OS Credential Dumping (OpenProcess and ReadProcessMemory)
- **T1055** — Process Injection (VirtualAllocEx, WriteProcessMemory)
- **T1055.001** — Dynamic-link Library Injection (LoadLibrary and CreateRemoteThread)
- **T1055.004** — Asynchronous Procedure Call (QueueUserAPC)
- **T1055.008** — Ptrace System Calls (ptrace)
- **T1055.012** — Process Hollowing (NtUnmapViewOfSection)
- **T1059** — Command and Scripting Interpreter (execve)
- **T1059.004** — Unix Shell (connect, dup2, and an exec function)
- **T1071** — Application Layer Protocol (InternetOpen, or connecting to an address in the binary)
- **T1105** — Ingress Tool Transfer (URLDownloadToFile)
- **T1129** — Shared Modules (dlopen, dlsym)
- **T1134** — Access Token Manipulation (OpenProcessToken, AdjustTokenPrivileges)
- **T1140** — Deobfuscate/Decode Files or Information (CryptDecrypt)
- **T1543.003** — Windows Service (CreateService)
- **T1547.001** — Registry Run Keys / Startup Folder (RegSetValueEx)
- **T1622** — Debugger Evasion (IsDebuggerPresent, NtQueryInformationProcess)

Not every finding has a technique. A program that listens for connections or changes the permissions of its memory gets points for that, but no ID, because no technique describes just that.

## How These Concepts Relate

```
                         Binary Upload
                               │
                               v
                    ┌─────────────────────┐
                    │   Format Parsing    │ ◄── Binary format knowledge
                    │ (ELF / PE / Mach-O) │
                    └──────────┬──────────┘
                               │
       ┌───────────────┬───────┴───────┬───────────────┐
       │               │               │               │
       v               v               v               v
┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
│   Imports   │ │   Strings   │ │   Entropy   │ │ Disassembly │
│   Analysis  │ │   Analysis  │ │  + Packing  │ │    + CFG    │
└──────┬──────┘ └──────┬──────┘ └──────┬──────┘ └─────────────┘
       │               │               │
       └───────────────┼───────────────┘
                       │
                       v
            ┌─────────────────────┐
            │   Threat Scoring    │ ◄── YARA rules
            │   + MITRE Mapping   │
            └─────────────────────┘
```

Format parsing comes first, because the later steps need to know where the sections are and where the program starts. The four analyses in the middle do not depend on each other. Packing detection is part of the entropy analysis and has a scoring category of its own. The threat scorer combines the imports, the strings, the entropy, and the anomalies in the format with the matches of the YARA rules. The disassembly adds no points. It is there to be read.

## Industry Standards and Frameworks

### OWASP

While OWASP focuses on web application security, binary analysis intersects with several OWASP concerns:
- **A08:2021 Software and Data Integrity Failures** — binary analysis verifies that distributed software hasn't been tampered with (supply chain attacks like SolarWinds, CCleaner, 3CX)
- **A06:2021 Vulnerable and Outdated Components** — import analysis reveals which libraries a binary links against

### MITRE ATT&CK

AXUMORTEM maps findings to these ATT&CK tactics and techniques:

| Tactic | Techniques Detected |
|--------|-------------------|
| Execution | T1059 (Command and Scripting Interpreter), T1059.004 (Unix Shell), T1129 (Shared Modules) |
| Persistence | T1543.003 (Windows Service), T1547.001 (Registry Run Keys / Startup Folder) |
| Privilege Escalation | T1055 (Process Injection) and its four sub-techniques above, T1134 (Access Token Manipulation), T1543.003, T1547.001 |
| Stealth | T1055 and its sub-techniques, T1134, T1140 (Deobfuscate/Decode Files or Information), T1622 (Debugger Evasion) |
| Discovery | T1622 |
| Credential Access | T1003 (OS Credential Dumping) |
| Command and Control | T1071 (Application Layer Protocol), T1105 (Ingress Tool Transfer) |

A technique can serve several tactics. Older books and reports say Defense Evasion where this table says Stealth. MITRE split that tactic in April 2026 into Stealth, which kept the ID TA0005, and Defense Impairment.

### CWE

Binary analysis detects indicators related to:
- **CWE-693** Protection Mechanism Failure (anti-debug bypasses)
- **CWE-506** Embedded Malicious Code (YARA rule matches)
- **CWE-829** Inclusion of Functionality from Untrusted Control Sphere (suspicious imports)

## Testing Your Understanding

1. A binary has an overall entropy of 7.4 and only 3 imports (`GetProcAddress`, `LoadLibraryA`, `VirtualAlloc`). The entry point is in the last section, which is named `UPX1`. What can you conclude about this binary, and which AXUMORTEM scoring categories would fire?

2. You analyze two binaries with identical SHA-256 section hashes for `.text` but different import tables. One imports `ReadFile` + `WriteFile`, the other imports `ReadFile` + `WriteFile` + `CreateRemoteThread` + `VirtualAllocEx`. How would AXUMORTEM's threat scores differ, and why might the second binary have been modified?

3. A PE binary has no suspicious imports, low entropy (5.2 overall), and passes all YARA rules. But string analysis finds `cmd.exe /c`, `powershell -enc`, and three Base64-encoded blobs starting with `TVqQ`. What does this tell you about the binary's behavior, and why didn't import analysis catch it?

## Further Reading

**Essential:**
- [PE Format Specification (Microsoft)](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) — authoritative reference for PE header structures
- [ELF Object File Format](https://gabi.xinuos.com/) — the ELF specification, part of the System V ABI
- [YARA Documentation](https://yara.readthedocs.io/) — rule syntax, modules, best practices
- [MITRE ATT&CK](https://attack.mitre.org/) — the full technique matrix referenced throughout

**Deep dive:**
- *Practical Malware Analysis* (Sikorski & Honig) — the definitive textbook on binary analysis
- *Practical Binary Analysis* (Andriesse) — focused on ELF with CTF-style exercises
- [The Art of Unpacking (Mark Vincent Yason)](https://www.blackhat.com/presentations/bh-usa-07/Yason/Whitepaper/bh-usa-07-yason-WP.pdf) — how packers defend themselves against debuggers and analysts

**Historical:**
- [SolarWinds SUNBURST Analysis (Microsoft)](https://www.microsoft.com/en-us/security/blog/2020/12/18/analyzing-solorigate-the-compromised-dll-file-that-started-a-sophisticated-cyberattack-and-how-microsoft-defender-helps-protect/) — detailed binary analysis of the trojanized DLL
- [Stuxnet Dossier (Symantec)](https://docs.broadcom.com/doc/security-response-w32-stuxnet-dossier-11-en) — full reverse engineering report
- [WannaCry Analysis (Kaspersky)](https://securelist.com/wannacry-ransomware-used-in-widespread-attacks-all-over-the-world/78351/) — report from the day of the outbreak: how it spread, which files it encrypts, and the scripts it leaves behind
