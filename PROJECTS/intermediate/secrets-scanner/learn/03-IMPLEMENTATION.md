# Implementation Walkthrough

This document walks through the key code files in Portia. For each section, we'll look at what the code does, why it's designed that way, and what to watch out for.

## Shannon Entropy (`internal/rules/entropy.go`)

The entropy module answers one question: "Is this string random enough to be a secret?"

**ShannonEntropy function:**
The function takes a string. It counts how many times each character appears, computes the probability of each character (count / total), then sums `-p * log₂(p)` across all characters.

Every character counts, symbols included. The function doesn't know which alphabet the string came from: 16 different characters give 4.0 bits, whether they are hex digits or symbols. An alphabet only sets the upper limit, which is why the thresholds below differ.

The counts are added up in sorted order, although a sum should not depend on the order of its parts. With floating point numbers it does: each addition is rounded, and a different order rounds differently. The counts are in a Go map, and Go picks a new order every time it loops over one. Without the sort, the entropy of the same token would be 4.693942707918267 in one report and 4.693942707918269 in the next.

**ExtractHighEntropyTokens function:**
A regex says where a secret starts and ends. The entropy scan has no regex, so this function cuts a line into runs of characters from one alphabet and returns the runs that are long and random enough. The detector calls it twice per line, for runs of at least 20 characters:
- Base64 (`A-Za-z0-9+/=`, plus `-` and `_` from the URL-safe variant): 4.5 bits
- Hex (`0-9a-fA-F`): 3.5 bits, because lowercase hex can't exceed 4 bits

**Thresholds in practice:**
- `password = "password"` → 2.75 bits (below the 3.0 of the `generic-password` rule, filtered out)
- `password = "P@ssw0rd123"` → 3.28 bits (above it, flagged)
- `password = "xK9mP2vL5nQ8jR3t"` → 4.0 bits (above it, flagged)
- `AKIAIOSFODNN7EXAMPLE` → no entropy check needed (structural rule, AKIA prefix is sufficient)

## Rule Registry (`internal/rules/registry.go`)

The registry is a simple map from rule ID to rule struct, with a few key methods:

**MatchKeywords** is the performance-critical function. For each rule in the registry, it checks if any of the rule's keywords appear (case-insensitive) in the content string. This is O(rules * keywords * content_length) in the worst case, but in practice, `strings.Contains` with short keywords against medium-length chunks is fast.

The return value is a slice of matching rules. If a chunk contains `password`, the registry returns all rules that have `password` as a keyword. If the chunk contains `AKIA`, it returns the AWS access key rule.

Keywords and pattern have to agree. A rule whose pattern accepts `ASIA...` keys but whose keywords only list `AKIA` never runs on an `ASIA...` key, and nothing tells you so. `TestKeywordsSelectEverythingAPatternMatches` in `builtin_test.go` generates strings from each pattern and checks that every one of them contains a keyword.

**EnableOnly and Disable** apply `rules.enable` and `rules.disable` from the config file. The entropy scan has no pattern to register, so `EntropyRule` stands in for it. Its ID `high-entropy-string` can be enabled and disabled like that of any rule.

**Global allowlists** are defined at the bottom of `registry.go`:
- `GlobalPathAllowlist` - regex patterns for paths to skip (go.mod, lock files, node_modules/, vendor/, build output, binary extensions, minified JS)
- `GlobalValueAllowlist` - regex patterns for values to ignore (example, test, dummy, fake, placeholder, YOUR_API_KEY, xxxx..., `${...}`, `{{...}}`, TODO, CHANGEME)

These apply to all rules, and so does the allowlist from the config file, which `SetAllowlist` hands to the registry. A rule can also have an allowlist of its own, for false positives that only this rule produces. No built-in rule needs one so far.

## Detection Rules (`internal/rules/builtin.go`)

Each rule is a `types.Rule` struct with these fields:

```go
type Rule struct {
    ID          string         // unique identifier like "aws-access-key-id"
    Description string         // human-readable "AWS Access Key ID"
    Severity    Severity       // SeverityCritical, SeverityHigh, etc.
    Keywords    []string       // fast pre-filter: ["AKIA", "ABIA", "ACCA", "ASIA"]
    Pattern     *regexp.Regexp // the actual detection regex
    SecretGroup int            // first capture group that can hold the secret (0=whole match)
    Entropy     *float64       // minimum entropy threshold (nil = no check)
    Allowlist   Allowlist      // per-rule path/value/stopword overrides
    SecretType  SecretType     // classification: APIKey, Token, Password, etc.
}
```

**Walking through the AWS access key rule:**

```go
{
    ID:          "aws-access-key-id",
    Description: "AWS Access Key ID",
    Severity:    types.SeverityCritical,
    Keywords:    []string{"AKIA", "ABIA", "ACCA", "ASIA"},
    Pattern:     regexp.MustCompile(`\b((?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16})\b`),
    SecretGroup: 1,
    SecretType:  types.SecretTypeAPIKey,
}
```

- **Keywords**: Four possible prefixes. If the chunk doesn't contain any of these four strings, skip this rule entirely.
- **Pattern**: Word boundary `\b`, then one of four prefixes, then exactly 16 uppercase alphanumeric characters, then word boundary. The whole match is captured in group 1.
- **SecretGroup**: 1 means extract from the first parenthesized group (the entire key).
- **No entropy threshold**: AWS keys have a fixed structure, so entropy validation isn't needed. The prefix + length is sufficient.
- **No allowlist**: `AKIAIOSFODNN7EXAMPLE`, the example key from the AWS documentation, has the right format and is reported like a real key. If your own docs contain it, add it to `allowlist.values` in the config file.

**Walking through the generic password rule:**

```go
{
    ID:          "generic-password",
    Description: "Password in Assignment",
    Severity:    types.SeverityHigh,
    Keywords:    []string{"password", "passwd", "pwd"},
    Pattern:     assignedSecret(`password|passwd|pwd`, 8),
    SecretGroup: 1,
    Entropy:     ptr(3.0),
    SecretType:  types.SecretTypePassword,
}
```

- **Keywords**: Three variations of "password". They also match inside longer names, such as `DB_PASSWORD` and `spring.datasource.password`.
- **Pattern**: A password has no format of its own, so `assignedSecret` builds a pattern from the names and goes by how the assignment is written. There are three ways:
  - `password = "correct horse battery staple"`: in quotes, any text of at least 8 characters
  - `"password": "s3cret!word"`: after a quoted name, as in JSON, one word with a digit or a symbol. Translation files map `"password"` to the word for it in another language, and that is no secret
  - `DB_PASSWORD=s3cretword`: without quotes, one word with a digit. In source code an unquoted word is usually a variable, as in `password = hashed_password`. The price is that `DB_PASSWORD=correcthorsebattery` is missed
- **Quotes**: `"it's-s3cret"` ends at the second `"` and not at the apostrophe. So each kind of quote has a capture group of its own, `"([^"]...)"` and `'([^']...)'`, and an escaped quote such as `\"` does not end the value either. A value that is cut short is worse than it looks: the report masks the part it knows and prints the rest
- **Types**: Pydantic settings, TypeScript, Rust, and Go put a type between the name and the value, as in `DB_PASSWORD: str = "..."`. `stringType` accepts one if it is a type for strings. Any word would be too much: `<token type="KeywordNamespace"/>` has the same shape, and a single syntax highlighter has thousands of those
- **Entropy threshold**: 3.0 bits. This filters out `password = "password"` (2.75 bits) while catching `password = "xK9mP2vL5nQ8jR3t"` (4.0 bits). It also takes care of the minimum length where the pattern has none, because 3.0 bits need at least 8 different characters.
- The `ptr()` helper function creates a `*float64` from a literal, since Go doesn't allow taking the address of a constant directly.

`assigned` is the smaller sibling of `assignedSecret`. It builds the patterns for keys that have an alphabet and a length but no prefix, such as a Twilio auth token (32 hex digits). Only the name next to them gives those away. It allows a type after the name as well, so `TWILIO_AUTH_TOKEN: str = "..."` is reported as what it is and not only as a generic token.

## Directory Source (`internal/source/directory.go`)

The directory source walks a filesystem and produces chunks:

**Chunks** looks at the path it was given first. If you name a path and it can't be scanned, "No secrets detected" would be a lie, so all of these are errors: the path is missing or unreadable, or it is a single file that is over the size limit, on the path allowlist, or not a regular file.

**WalkDir callback**: For each file system entry below that path:
1. Check context cancellation (allows clean shutdown)
2. Skip directories on `GlobalPathAllowlist` with everything in them (`.git`, `node_modules`, `vendor`, `dist`, `.venv`, etc.)
3. Skip everything that isn't a regular file: links, named pipes, devices
4. Skip binary file extensions (`.png`, `.jpg`, `.exe`, `.zip`, etc.)
5. Skip files on `GlobalPathAllowlist` (lock files, minified JS) and files that match an exclude pattern
6. Skip files over the size limit (default 1 MB), and count them
7. If all checks pass, call `readFile`, `splitIntoChunks`, and `sendChunks`

One unreadable file is no reason to give up on the rest, so its error goes into a list and the walk continues. The CLI prints the list from `Unreadable()` when the scan is done, and the number from `TooLarge()`. The other files are skipped without a word: you excluded them, they contain no text, or they are on `GlobalPathAllowlist`, where nothing is ever reported. A database dump over the limit is different. It is a good place for a secret, and `--max-size` gets it scanned.

**readFile**: Reads the file through an `io.LimitReader` that stops at the size limit. Checking the size first isn't enough, because a log file can grow between the check and the read.

**splitIntoChunks** (`source.go`): Cuts the content into lines and turns every 50 of them into a `types.Chunk`. The caller passes a chunk that says where the content is from, and each piece is a copy of it with its own text and starting line number. Blank lines count, otherwise every finding after one would point at the wrong line. The git source uses the same function.

**sendChunks** (`source.go`): Sends the chunks into the channel, and stops as soon as the context is cancelled. Without that `select`, a cancelled scan would block forever on a full channel that no worker reads from anymore.

**Why 50-line chunks?** This is a tradeoff between memory usage and detection accuracy. Larger chunks use more memory per worker. Smaller chunks might split a multi-line secret across two chunks. 50 lines is a practical middle ground: most secrets fit on a single line, and 50 lines is small enough to process quickly.

**isSkipped** (`source.go`): Says for both sources which files are not worth reading: binary extensions, paths on `GlobalPathAllowlist`, and what the user excluded. `isExcluded` does the last part and checks each pattern in two ways:
- `filepath.Match` against the filename (base name only). This handles patterns like `*.env`
- `strings.Contains` against the full relative path. This handles patterns like `test/fixtures`

Blanks around a pattern do not count, so `--exclude "vendor/, docs/"` works, and a pattern that is empty is skipped. `--exclude "vendor/,"` arrives as two patterns, `vendor/` and an empty string. Every path contains the empty string, so without that check one comma too many would exclude every file, and the scan would report a clean project.

## Git Source (`internal/source/git.go`)

The git source uses go-git v5 to scan repository history without shelling out to the `git` binary.

**openRepository**: Tries the path as it is first, so a bare repository is opened itself and not the repository it lies in. If there is none, it looks for `.git` in the directories above, like git does. The path has to exist for that. Otherwise a typo such as `portia git ./servces/api` would quietly scan the repository around it.

**Versions instead of commits:** A git commit is a snapshot of all files, not a list of changes. If you scan every snapshot, you find the same password in every later commit, and you blame the authors of those commits, who may have done nothing but fix a typo in the README. So the scan works with versions. A version is a path together with the hash of its content. A file that did not change has the same hash in the next commit, so it is the same version:

```go
type version struct {
    path string
    hash plumbing.Hash
}

type versions map[version]bool
```

**addTree** walks the files of one commit and calls `visit` for the versions it has not seen before:

```go
for _, entry := range tree.Entries {
    v := version{path: dir + entry.Name, hash: entry.Hash}
    if entry.Mode == filemode.Submodule || seen[v] {
        continue
    }
    seen[v] = true

    if entry.Mode == filemode.Dir {
        err = seen.addTree(ctx, repo, v.hash, v.path+"/", visit)
    } else {
        err = visit(v)
    }
    if err != nil {
        return err
    }
}
```

Directories are versions too. The hash of a directory covers everything below it, so if it is known, nothing in it can be new, and the walk skips it. A commit that changes one file costs a few directory reads, no matter how large the repository is.

**scanHistory** puts it together:
1. `selectCommits` picks the commits, newest first by commit date, like `git log`. `--depth` stops it after that many, and `--since` leaves out older ones
2. `parentsFirst` puts every commit after its parents. Then the first commit that has a version is the one that added it. Reversing the list is not enough: if the clock of a colleague was five days slow, their commit looks older than the one it builds on
3. `addTree` runs for one commit after the other with the same `versions`. Every new one goes through `isSkipped`, the size limit, and a check for binary content. What is left is cut into 50-line chunks and sent with the SHA, author, and position of the commit

**Where the history is cut off:** The oldest commit of a limited scan has parents that were not scanned. All of its files are new to the scan, so `--depth 1` finds a secret that has been there for years. The author of that commit did not necessarily write it, so `Author` stays empty. In a shallow clone the parents are not even there. Git lists the commits where the clone ends in `.git/shallow`, and `selectCommits` does not go past them.

**scanStaged**: For pre-commit scanning:
1. Adds all files of HEAD to a `versions` set
2. Reads the git index (staging area), which lists every file the next commit will have
3. Sends the files whose version is not in the set. Those are the ones the commit adds or changes

`readIndex` looks at the variable `GIT_INDEX_FILE` first. `git commit -a` stages the files in a temporary index while the hook runs, and tells the hook with this variable where to find it. A hook that reads `.git/index` anyway sees the state before that and lets the secret through.

**Missing objects are errors:** go-git has a `TreeWalker` that looks like the obvious choice for `addTree`. There are two reasons not to use it. It stops with an error at file names such as `Icon\r`, which macOS creates and git accepts. And when a directory is missing from the object database, as in a clone made with `--filter`, it ends the walk as if there were no more files. A scanner has to tell "nothing found" from "not looked at", so `addTree` reads `Tree.Entries` itself, and every error names what could not be read.

## Detector (`internal/engine/detector.go`)

The detector is where rules meet content:

**Detect function flow:**
1. Split chunk content into lines
2. Call `registry.MatchKeywords(chunk.Content)` to get only relevant rules
3. For each matched rule, for each line:
   - Run `rule.Pattern.FindAllStringSubmatchIndex(line, -1)` to find all matches
   - For each match, call `extractSecret` to get the secret from the capture group
   - If the rule has an entropy threshold, compute entropy and skip if below threshold
   - Call `accepts`, which runs `FilterFinding` and then checks the allowlist from the config file
   - If all checks pass, append to findings
4. Call `detectHighEntropy` on the same lines, whether or not a rule matched

**extractSecret function:**
```go
func extractSecret(line string, loc []int, group int) string {
    if group > 0 {
        for i := group * 2; i+1 < len(loc); i += 2 {
            if loc[i] >= 0 {
                return line[loc[i]:loc[i+1]]
            }
        }
    }
    if len(loc) >= 2 {
        return line[loc[0]:loc[1]]
    }
    return ""
}
```

The `loc` array from `FindAllStringSubmatchIndex` contains pairs of start/end indices for each capture group. Group 0 is the whole match (indices 0,1), group 1 is the first parenthesized group (indices 2,3), etc. A group that didn't participate in the match has negative indices. That is normal for a pattern with alternatives: `generic-password` has five groups, and each match fills one of them. So the function starts at the requested group and returns the first one that participated. If there is none, it falls back to the whole match.

**detectHighEntropy function:** Looks for random-looking strings on lines that contain an assignment, and skips what a rule already reported on the same line. `=` and `_` belong to the URL-safe base64 alphabet, so an unquoted `SESSION_ID=Zk3vQ9...` arrives as one token. `assignedValue` cuts the name off. Only the value is reported, and it has to look random on its own.

## Filter (`internal/engine/filter.go`)

The filter chain is the final defense against false positives:

**IsStopword**: Recognizes identifiers by the words they are made of:

```go
func IsStopword(secret string, extra []string) bool {
    lower := strings.ToLower(secret)
    if stopwords[lower] || containsWord(secret, extra) {
        return true
    }

    if !strings.Contains(secret, "/") && hasRandomPart(secret) {
        return false
    }

    return slices.ContainsFunc(
        splitWords(lower),
        func(word string) bool { return stopwords[word] },
    )
}
```

`splitWords` splits on `_`, `-`, `.`, and `/`, and each part is looked up on its own. `module_controller_config` splits into ["module", "controller", "config"], all of which are stopwords. Searching for stopwords anywhere in the value would be simpler, but it would also drop `9tLdata7QwZx`, because "data" happens to be in it.

`hasRandomPart` keeps a real secret that contains a word. It looks for a part that switches between letters and digits at least twice, such as `Zp71mQ` in `Kx92-node-Zp71mQ`. Parts of identifiers rarely do that: `v2` and `sha256` switch once. A value with a slash is a path or a URL, where such a part is only an ID, so there it doesn't help.

**IsReference** recognizes values that say where a secret is kept: paths, URLs, and dotted names such as `settings.db.password`. The shape alone doesn't tell a dotted name from a password, because `Winter.2024` and `john.smith1980` look the same. What tells them apart is that the last part of a reference names the thing it refers to. So `secretNamePattern` has to match there.

**IsPlaceholder** checks `GlobalValueAllowlist`, and then values in brackets. `<your token>`, `{password}`, and `{2}` are placeholders. `{xK9m;P2vL!5nQ8}` is not: ODBC connection strings put a password in braces when it contains symbols. `isBracketedDescription` takes a value for a secret if there is a symbol in the middle of a word or a random word in it. A symbol at the start is no such sign, since that is how templates mark a variable, as in `{$password}` and `{%s}`.

**FilterFinding orchestration:**
```
IsPlaceholder(secret)  → true = skip
IsTemplated(secret)    → true = skip
IsReference(secret)    → true = skip, unless the rule has a fixed format
IsStopword(secret)     → true = skip, unless the rule has a fixed format
GlobalPathAllowlist    → match = skip
rule.Allowlist         → match = skip
All checks pass        → finding is real
```

Each layer is independent. A finding only needs to be caught by one layer to be filtered out.

A rule has a fixed format if it has a pattern and no entropy threshold. `github_pat_...` starts with a dictionary word, and a database URL is a URL, so the two checks that look at the wording of a value would drop exactly what those rules are for.

## Pipeline (`internal/engine/pipeline.go`)

The pipeline connects everything with Go concurrency primitives:

**Setup:**
```go
chunks := make(chan types.Chunk, p.workers*4)
findingsCh := make(chan types.Finding, p.workers*4)
g, gctx := errgroup.WithContext(ctx)
```

Two buffered channels: one for chunks (source → workers), one for findings (workers → collector). Buffer size is `workers * 4` for backpressure balance.

**Source goroutine:** Runs `src.Chunks(gctx, chunks)` and defers `close(chunks)`. When the source finishes (or context is cancelled), the channel closes and workers drain remaining items.

**Worker goroutines:** Each worker loops over the chunks channel:
```go
for chunk := range chunks {
    if gctx.Err() != nil {
        return gctx.Err()
    }
    results := p.detector.Detect(chunk)
    for _, f := range results {
        findingsCh <- f
    }
}
```

Workers share a `sync.WaitGroup` separate from the errgroup. When all workers are done, a goroutine closes the findings channel.

**Collector goroutine:** Simple loop that collects all findings into a slice:
```go
for f := range findingsCh {
    mu.Lock()
    allFindings = append(allFindings, f)
    mu.Unlock()
}
```

The mutex isn't strictly necessary since there's only one collector goroutine, but it protects against future changes and makes the data race detector happy.

**Deduplication:** After all goroutines complete, `dedup` sorts the findings by commit, file, and line, and drops every finding whose rule, file, and secret it has seen before. So a secret that is repeated in a file is reported once, at its first line.

The commit is not part of that key. If Alice adds a password and Bob later changes another line of the same file, there are two versions of the file with the same password in them. That is one secret. Alice's commit comes first, so her finding is the one that stays.

"First" means `CommitIndex`, the position that the git source gave the commit, and not its date. A rebase gives a whole series of commits the same second. It also keeps their author dates, which can be older than the commit that the series now builds on.

## HIBP Client (`internal/hibp/client.go`)

The HIBP client checks secrets against Troy Hunt's breach database:

**SHA-1 hashing:** The secret is hashed with SHA-1 (yes, SHA-1 is cryptographically broken, but HIBP uses it as a lookup key, not for security). The hash is uppercased and split: first 5 characters are the prefix, remaining 35 are the suffix.

**k-anonymity query:** Send the prefix to `https://api.pwnedpasswords.com/range/{prefix}`. The API returns all hash suffixes that share that prefix, along with occurrence counts:
```
0018A45C4D1DEF81644B54AB7F969B88D65:21
00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2
```

The client parses each line, splits on `:`, and checks if any suffix matches ours. If so, the secret was found in a breach. It reads the response to the end before it returns, even after a match. If the connection breaks, `bufio.Scanner` hands out the piece of the line it has, and a count of 12345 arrives as 123. Only `scanner.Err()` after the loop tells that apart from a complete response.

**Failed lookups:** `Check` returns an error for anything but a complete answer. `checkHIBP` in `internal/cli/scan.go` marks the finding with `HIBPError` and counts it in `HIBPFailed`, so a report never says "not found in breaches" about a password that nobody looked up.

**LRU cache:** Before making an API call, check the cache using the full hash as the key. The LRU cache holds 10,000 entries. A password that is repeated in many files costs one request. The 5-character prefix would be the wrong key: a cache entry only says whether one hash was in the response, so another password with the same prefix would get an answer that is not about it.

**Circuit breaker:** Wraps each lookup, with its retries, in a `gobreaker.CircuitBreaker`. Settings:
- Consecutive failures that open it: 5
- Timeout (recovery period): 60 seconds
- Requests in half-open state: 1
- After 5 straight failures, the circuit opens and immediately returns an error for all subsequent calls. After 60 seconds, it enters half-open state and lets one request through to test if the API is back. If that one succeeds, the circuit closes. If not, it is open for another 60 seconds.

The setting to be careful with is one that isn't there. With an `Interval`, gobreaker sets its counters back to zero on a schedule. A lookup that keeps getting 429 responses takes 6 seconds, because `queryAPI` waits 2 and then 4 seconds before it asks again. Five of those take more than 30 seconds. With an `Interval` of 30 seconds, the counters are cleared before the fifth failure arrives, every time, and the breaker never opens in the one situation it is most needed for.

`client_test.go` tests this in a `synctest` bubble. Inside of it, time is simulated and jumps ahead as soon as every goroutine is waiting, so minutes of waiting pass in a moment.

**baseURL field:** The client has a `baseURL` field that defaults to the real HIBP API URL. In tests, this is overridden to point at an `httptest.Server`. This avoids the need for interface-based mocking and keeps the code simple.

## Reporters (`internal/reporter/`)

**Terminal reporter** (`terminal.go`):
- Sorts findings by severity (CRITICAL first), and keeps the order of commit, file, and line among equals. That takes `sort.SliceStable`, since `sort.Slice` shuffles them
- Colors: bold red for CRITICAL, red for HIGH, yellow for MEDIUM, blue for LOW
- Masks secrets: shows the first and last 6 characters from a length of 24, the first and last 4 from a length of 16, and nothing of a shorter secret. That is never more than half of it
- Prints the source line for context, with every secret of the scan masked. A line such as `DB_PASSWORD=... API_KEY=...` holds two, and each finding prints the whole line. `contextMasker` replaces them before `truncateLine` cuts the line, because half a secret would no longer be recognized. `Report` does that once for each line and not once for each finding. A JSON dump can be one line of 500 KB with thousands of tokens in it, and going through all of it again for every token would take half a minute
- Prints file names, source lines, secrets, and authors with `ui.Printable`. It writes invisible characters out as escapes, such as `\x1b`. A terminal obeys them otherwise: a comment with `\x1b[9A\x1b[0J` in it moves the cursor up nine lines and erases everything from there on, including the finding
- Truncates commit SHAs to 8 characters for readability
- Shows entropy values when present
- Shows HIBP breach status and count when checked, and says when a lookup failed

**JSON reporter** (`json.go`):
- Produces a JSON object with `findings` array and `summary` object
- Each finding has: rule_id, description, severity, secret (masked), entropy, file, line, commit, author, hibp_status, breach_count
- Summary has: total_files, total_findings, total_rules, duration, hibp_checked, hibp_breached, hibp_failed
- Leaves out keys that have no value, such as `commit` in a directory scan

**SARIF reporter** (`sarif.go`):
- Produces SARIF v2.1.0 compliant JSON
- Maps Portia severity to SARIF levels: CRITICAL/HIGH = "error", MEDIUM = "warning", LOW = "note"
- Each finding becomes a SARIF `result` with `ruleId`, `message`, `level`, and `locations`
- The file in a location is a URI, not a path. `url.URL{Path: ...}.String()` escapes what has a meaning there: `c#1.py` becomes `c%231.py`, because `c#1.py` as a URI is position `1.py` in a file named `c`
- Rule definitions are included in the `tool.driver.rules` array
- Custom properties go in `result.properties`: `commit`, `entropy`, `hibp_breached`, `breach_count`, and `hibp_failed`. The secret itself is left out, masked or not
- `results` is an empty array when nothing was found. A nil slice would be encoded as `null`, which the SARIF schema rejects
