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
- `password = "Summer2024"` → 2.92 bits (flagged, because 2.5 bits are enough for a password of at least 8 characters with a letter and a digit)
- `password = "P@ssw0rd123"` → 3.28 bits (above it, flagged)
- `password = "xK9mP2vL5nQ8jR3t"` → 4.0 bits (above it, flagged)
- `AKIAIOSFODNN7EXAMPLE` → no entropy check needed (structural rule, AKIA prefix is sufficient)

## Rule Registry (`internal/rules/registry.go`)

The registry is a simple map from rule ID to rule struct, with a few key methods:

**MatchKeywords** is the performance-critical function. For each rule in the registry, it checks if any of the rule's keywords appear (case-insensitive) in the content string. This is O(rules * keywords * content_length) in the worst case, but in practice, `strings.Contains` with short keywords against medium-length chunks is fast.

The return value is a slice of matching rules. If a chunk contains `password`, the registry returns all rules that have `password` or a part of it as a keyword. If the chunk contains `AKIA`, it returns the AWS access key rule. They are sorted by ID, because a Go map has no order of its own, and what is found first on a line decides whether a part of it is reported again. Rules marked as `LastResort` come at the end of the slice. They only report what no other rule found, so the detector has to run them last.

**HasKeyword** is the same check for a single rule. The detector uses it to skip the lines of a chunk that have none of its keywords.

Keywords and pattern have to agree. A rule whose pattern accepts `ASIA...` keys but whose keywords only list `AKIA` never runs on an `ASIA...` key, and nothing tells you so. `TestKeywordsSelectEverythingAPatternMatches` in `builtin_test.go` generates strings from each pattern and checks that every one of them contains a keyword. The five rules with `KeywordsAreContext` are left out, because their keywords name the provider and are not a part of the token.

**EnableOnly and Disable** apply `rules.enable` and `rules.disable` from the config file. The entropy scan has no pattern to register, so `EntropyRule` stands in for it. Its ID `high-entropy-string` can be enabled and disabled like that of any rule.

**Global allowlists** are defined at the bottom of `registry.go`:
- `GlobalPathAllowlist` - regex patterns for paths to skip (go.mod, lock files, node_modules/, vendor/, .git/, build output, images, audio, video, fonts). Files on this list are skipped without a word, so archives and databases are not on it, and a file that people put settings into should not be either. For Terraform, Bundler, and Gradle the pattern is `(?:^|/)\.(?:terraform|bundle|gradle)/[^/]*(?:[^/d]|[^/.]d)/`. It matches the subdirectories with downloads and caches, but not the files next to them, such as `.terraform/terraform.tfstate`, `.bundle/config`, and `.gradle/gradle.properties`, where passwords end up. A name that ends in `.d`, as in `.gradle/init.d`, means a directory for settings, so the pattern lets those through as well. Go's regular expressions have no `(?!...)` for "anything but", which is why it has to spell out every other ending. An exception is `.git/config`. It is skipped with the rest of `.git/`, and the README says how to scan it
- `GlobalValueAllowlist` - regex patterns for values to ignore (example, test, dummy, fake, placeholder, YOUR_API_KEY, xxxx..., `${...}`, `{{...}}`, TODO, CHANGEME). Web frameworks have a pattern as well. In `Route::post('password', 'PasswordController@reset')`, Laravel names the code that handles the route, and because of the `@` that looks like a password

These apply to all rules, and so does the allowlist from the config file, which `SetAllowlist` hands to the registry. A rule can also have an allowlist of its own, for false positives that only this rule produces. `EntropyRule` has one for minified JavaScript and CSS. A single `d3.min.js` has more than a hundred strings that look random. The other rules go by a name or a known format, so they search minified files like any other, and find the key that somebody is about to publish in `app.min.js`. The other two allowlists are about names. The ARN `arn:aws:secretsmanager:eu-west-1:123456789012:secret:db-a1b2c3` has `secret:` in front of something that looks like one, and so has the `PublicKeyToken=b77a5c561934e089` of a .NET assembly. The patterns of `generic-secret` and `generic-token` have an alternative that matches these as a whole. It starts before the name does, or it comes first, so that no other one can match a part of them, and the allowlist drops the result.

## Detection Rules (`internal/rules/builtin.go`)

Each rule is a `types.Rule` struct with these fields:

```go
type Rule struct {
    ID                 string         // unique identifier like "aws-access-key-id"
    Description        string         // human-readable "AWS Access Key ID"
    Severity           Severity       // SeverityCritical, SeverityHigh, etc.
    Keywords           []string       // fast pre-filter: ["AKIA", "ABIA", "ACCA", "ASIA"]
    KeywordsAreContext bool           // a keyword anywhere in the chunk is enough
    Pattern            *regexp.Regexp // the actual detection regex
    SecretGroup        int            // first capture group that can hold the secret (0=whole match)
    Entropy            *float64       // minimum entropy threshold (nil = no check)
    MixedEntropy       *float64       // lower one for 8 and more characters with a letter and a digit
    LastResort         bool           // only reports what no other rule found on the line
    Allowlist          Allowlist      // per-rule path/value/stopword overrides
    SecretType         SecretType     // classification: APIKey, Token, Password, etc.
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
    Keywords:    []string{"pass", "pwd"},
    Pattern: regexp.MustCompile(
        assignedPair(passwordNames+`|`+shortPasswordNames) + `|` +
            assignedText(passwordNames+`|`+prefixedNames, 8) + `|` +
            passwordForms(passwordNames) + `|` +
            assignedWord(passwordNames+`|`+shortPasswordNames),
    ),
    SecretGroup:  1,
    Entropy:      ptr(minWordEntropy),
    MixedEntropy: ptr(minMixedEntropy),
    SecretType:   types.SecretTypePassword,
}
```

- **Keywords**: They also match inside longer names, such as `DB_PASSWORD` and `spring.datasource.password`.
- **Pattern**: A password has no format of its own, so the pattern goes by the name and by how the value is written. `assignment.go` builds it, see below. The parts take different names. Behind `password` or `DB_PASS`, any text in quotes counts, as in `DB_PASS = "correct horse battery"`. Behind a bare `pass` it has to be a single word with a digit or a symbol, because `pass: "All tests are green"` is a message. `passwordForms` has what only makes sense for a password, such as `requirepass "..."` in the settings of Redis, or `password_hash = generate_password_hash("...")`, where the name says hash but the text in the brackets is the password. `assignedPair` finds what is no password: the first of two texts in a row, as in `setUserPassword("bob", "s3cretw0rd")`, and the first of three arguments behind a `set`, as in `keyring.set_password("app-2024", user, password)`. It has to come first, because of two alternatives that match at the same place, Go takes the one on the left.
- **Entropy threshold**: 3.0 bits. This filters out `password = "password"` (2.75 bits) while catching `password = "xK9mP2vL5nQ8jR3t"` (4.0 bits). It also takes care of the minimum length where the pattern has none, because 3.0 bits need at least 8 different characters.
- **MixedEntropy**: 2.5 bits, for a password of at least 8 characters with a letter and a digit. Without it, `Summer2024` (2.92 bits) would be too simple to report. `minEntropy` in `internal/engine/detector.go` picks the threshold for each value. It stays at 3.0 bits for what `numberedName` matches, because `password = password2` copies a variable.
- The `ptr()` helper function creates a `*float64` from a literal, since Go doesn't allow taking the address of a constant directly.

Two more rules look for passwords, both as a `LastResort`. `command-password` knows the commands and statements that take one without a word for it, such as `curl -u bob:s3cretword` and `IDENTIFIED BY 's3cretword'` in SQL. An option such as `-u` has to be among the 20 arguments behind its command, and a `;`, a `|`, or a `&&` ends the command. Otherwise the `-p` in `docker login acme.io && docker run -p 48291:3306 mysql` would belong to the login. Quotes make a difference here, as they do for a shell: `curl -H "Accept: a/b; q=1" -u bob:s3cretword` is one command, because the semicolon is part of an argument. `url-password` finds the one in `https://bob:s3cretword@git.acme.io`. The host may be missing, because code often adds it later, as in `"https://bob:s3cretword@" + host`. The rule also reads two addresses with a form of their own: `root:s3cretword@tcp(db:3306)/app` for the MySQL driver of Go, and `jdbc:oracle:thin:bob/s3cretword@db:1521:xe`. With a token in place of the password, such as `ghp_...`, the rule for that token reports it, and the general one stays quiet.

`url-password` also has to recognize a URL that has no password. In `jdbc:sqlserver://db:1433;user=sa;password=p@ssw0rd2024`, everything from `1433` to `p` stands between a colon and an `@`. Go's regular expressions cannot say "anything but a port", so the pattern takes it, and the allowlist of the rule drops it: a value that starts with a number and a separator, and a value that has a parameter such as `user=` before its first `@`. The rules for database URLs share the second part, because on Azure a user can be called `bob@server`, and `?user=bob@server&password=` is no login.

## Values Without a Format (`internal/rules/assignment.go`)

`assignedText` and `assignedWord` turn a list of names into a pattern for everything that can be a value next to one of them. Too little, and `Server=db;Password=s3cretword;Encrypt=True` goes unnoticed because of a semicolon. Too much, and every `password = hashed_password` in a code base is a finding. So each way of writing a value has its own condition:

| Written like this | What counts |
|-------------------|-------------|
| `password = "correct horse battery"`, `--password "correct horse battery"`, `CREATE USER bob PASSWORD 'correct horse battery'` | Any text of at least 8 characters |
| `"password": "s3cret!word"` | One word with a digit or a symbol. Translation files map `"password"` to the word for it in another language, and that is no secret |
| `DB_PASSWORD=s3cretword` | One word with a digit. In source code an unquoted word is usually a variable. The price is that `DB_PASSWORD=correcthorsebattery` is missed |
| `{user: bob, password: s3cretw0rd}` | One word that has digits on both sides of a lower-case letter, or a digit and a symbol. This is where code has its variables, and `hashedPassword2` is a common name for one |
| `Server=db;Password=correcthorsebattery;Encrypt=True` | One word of at least 8 characters, with any symbol except for quotes and `;`. Minified JavaScript looks the same, as in `x=1;user.password=read(form);`, so what is code has to be dropped afterwards |
| `<password>s3cretword</password>` | One word with a digit or a symbol |

`assignedWord` has the full list, with one entry for each form. All of them are alternatives of one pattern, and each has a capture group for the value.

A few things to watch out for:
- **Quotes**: `"it's-s3cret"` ends at the second `"` and not at the apostrophe. So each kind of quote has a capture group of its own, and an escaped quote does not end the value either. Most languages write one as `\'`, but YAML and SQL double it, as in `'it''s-s3cret'`. A value that is cut short is worse than it looks, because a breach lookup for a part of a password says nothing about the password
- **The end of an unquoted value**: In `?password=s3cret99word&lang=en`, everything after the `&` belongs to the next parameter. A breach lookup for `s3cret99word&lang=en` would find nothing and mean nothing. So the pattern takes the shortest value that such a parameter can follow. A signed URL for Azure is the exception. Its token is a list of parameters itself, `sp=r&st=...&sig=...`, and cutting it at the first `&` would leave the signature out. What ends a value depends on where it is. In `set DB_PASSWORD=s3cret99word&&node app.js`, the `&&` starts the next command. In an `.env` file, `DB_PASSWORD=s3cret99&&word` is a password with two `&` in it
- **Brackets**: `password = aB3(kL;9` is in an `.env` file, and `password = get(user1)` in a program. A connection string and minified JavaScript have the same problem. Go's regular expressions cannot say "anything but a call", so the pattern takes both. It gives this capture group a name, and by that name the detector knows that it has to ask `IsCode`. A bracket at the end is the hard case. `monkey12)` can be a password, but `login(user=name1, password=password12)` ends in the same way. `EndsCall` decides for the call, unless the name in front of the bracket mixes letters and digits like random text or ends in a year, as in `Welcome2024)`. Behind a `;`, as in `Server=db;Password=monkey12);`, no call can end, so there nobody asks it
- **Functions**: `password := []byte("s3cretword")` has a password in it, and `password = getenv("DB_PASSWORD1")` has the name of a variable. The two look alike, so the pattern has to know the function. `conversions` lists those that turn a text into another type, encode it, or hash it. Behind any other function, `inAnyFunction` goes by the text alone. In `password = load("s3cret!word")` it has a digit and a symbol, and the name of a variable has no symbol. Two other things have one, and `IsAddress` knows them: the selector of an element on a web page, as in `password = page.locator("input#password1")`, and the address of a computer, as in `password = getpass("root@192.168.1.10")`
- **Types**: Pydantic settings, TypeScript, Rust, and Go put a type between the name and the value, as in `DB_PASSWORD: str = "..."`. C# has `{ get; set; }` there. `stringType` accepts that, and a type if it is one for strings. Any word would be too much: `<token type="KeywordNamespace"/>` has the same shape, and a single syntax highlighter has thousands of those

`assigned` is the smaller sibling. It builds the patterns for keys that have an alphabet and a length but no prefix, such as a Twilio auth token (32 hex digits). Only the name next to them gives those away. It allows a type after the name as well, so `TWILIO_AUTH_TOKEN: str = "..."` is reported as what it is and not only as a generic token.

## Directory Source (`internal/source/directory.go`)

The directory source walks a filesystem and produces chunks:

**Chunks** looks at the path it was given first. If you name a path and it can't be scanned, "No secrets detected" would be a lie, so all of these are errors: the path is missing or unreadable, or it is a single file that is over the size limit, a Git LFS pointer, on the path allowlist, or not a regular file.

**WalkDir callback**: For each file system entry below that path:
1. Check context cancellation (allows clean shutdown)
2. Skip directories on `GlobalPathAllowlist` with everything in them (`.git`, `node_modules`, `vendor`, `dist`, `.venv`, etc.)
3. Skip everything that isn't a regular file: links, named pipes, devices
4. Skip files on `GlobalPathAllowlist` (lock files, images) and files that match an exclude pattern
5. Call `readFile`, which refuses files over the size limit (default 1 MB)
6. Call `decode`, which turns the bytes into text
7. Call `sendChunks`, which cuts the text with `splitIntoChunks` and sends the pieces

One unreadable file is no reason to give up on the rest, so the walk continues, and the file goes into the list that `NotScanned` returns. A database dump over the limit goes there too. It is a good place for a secret, and `--max-size` gets it scanned. Steps 2 to 4 skip files without a word. That is only fair if people can look up what they concern, so the README lists it.

**readFile**: Returns the whole file or an error, never the first part of it. Checking the size before reading isn't enough, because a log file can grow between the check and the read. So the function reads up to the limit through an `io.LimitReader` and then tries to read one more byte. If there is one, the file is too large, whatever its size was a moment ago.

**decode** (`source.go`): Looks at what is in a file, because the name is a poor hint. A Jest snapshot ends in `.snap` like a package for Ubuntu, and `settings.dat` can be anything. It returns the text to search, and it names a file that can have more in it than that:
- *A Git LFS pointer.* Three lines of text with the hash and the size of the real file, which is stored elsewhere. There is nothing to search, but only if there is nothing else in the file. On a computer without Git LFS, a script can append `DB_PASSWORD=...` to a pointer like to any other text file. So `wholeLFSPointer` has to match all of it, and not only the first line.
- *Compressed.* Zip, gzip, and similar formats start with bytes of their own, the `signature`. No pattern matches compressed text, but an archive can also store a file as it is, and Python's `zipapp` does that by default. So the file is searched like any other. A PDF is on the list because most of its text is compressed as well.
- *Binary.* Programs, databases, and the swap files of an editor hold plain text between other things. A `.env.swp` that was committed by accident is a classic. `isBinary` goes by a zero byte, which text does not have. A small compressed file often has none either. If its format has no signature here, as is the case with Brotli, two signs together give it away: it is not UTF-8, and it has control characters that text does not use. The first one alone would not do, because an old text file in Latin-1 is not UTF-8 either. Text from a mainframe can be in EBCDIC, where not even the letters have the codes that a pattern looks for. The sign for that is a file without a single space or line feed.

**decodeText** (`source.go`): Finds out how to read the bytes. The rules expect UTF-8, where `password` has 8 bytes. In UTF-16 it has 16, every second one of them zero, and no pattern matches that. Such a file usually starts with a byte order mark, `FF FE` or `FE FF`, so it seems easy to convert. But a file can have two encodings. `>` in Windows PowerShell 5.1 writes UTF-16, and if Git Bash later appends a line with `>>`, that line is plain text. Converted along with the rest, it turns into Chinese characters, and the password in it is gone. PowerShell does the same damage to a plain `.env`, where its `>>` appends UTF-16. So a file with a zero byte is read in more than one way:
1. The whole file as UTF-16, if it starts with the mark. Without one, `orderWithoutMark` goes by the first letter: `70 00` is a `p` in little endian, `00 70` is one in big endian. If the text has a zero character in it then, it is not text, and this reading is dropped
2. The bytes as they are. In UTF-16 text this leaves single letters, since the detector ends a line at a zero byte. What it finds is the plain text
3. Each line with UTF-16 letters in it on its own, by `decodeLines`, if the first reading does not have it. A letter takes two bytes, so a plain line of odd length shifts everything behind it, and the first reading puts the wrong bytes together. `decodeLines` tries both positions

The third reading does without the byte order, because `pwd` is `70 00 77 00 64 00` in little endian and `00 70 00 77 00 64` in big endian. Skip the first zero, and the only difference is at the end, where the last letter has no zero byte behind it. In a file with a line break at the end, the line break brings one. Otherwise `decodeText` adds it.

A reading that does not fit gives gibberish, and gibberish matches no rule. A secret that two readings have in common is still one finding, because the pipeline drops duplicates. Two things can be off:
- *The line number.* An editor that goes by the mark shows plain lines as Chinese characters without a line break, and the first reading sees the same. So the number of a UTF-16 line behind them can be lower than the one from `cat -n`
- *Letters above U+00FF.* An `ł` is `42 01` or `01 42`, without a zero byte. Only the first reading knows the byte order, so in a big-endian line behind other text such a letter turns into another one. The third reading also ends a line at every byte `0A`, and `上` has one in it

**Inexact text:** A secret with one wrong letter is still worth a finding. A breach lookup is stricter, because the hash of a password with one wrong letter has nothing to do with the hash of the password. It would not be in the list, and the report would call a password clean that everybody knows. The same happens in a database, where the next value can start right behind the password. So `decode` marks the text of compressed and binary files as inexact, and `decodeText` does the same for a file with a mark that has more in it than UTF-16. There are four signs:
- An odd number of bytes
- UTF-16 letters where the byte order of the mark has none. In little endian, the letters of a file with a mark start at an even position. If the third reading finds some at an odd one, something shifted them
- A line feed of the other byte order. `0A 00` is a line feed in little endian. Read as big endian it is U+0A00, and Unicode has no letter with that number
- A line that ends in plain text. In UTF-16 the byte in front of a `0A` is a zero, or it belongs to a letter above U+00FF, so `hasPlainText` looks for readable bytes there. But letters can have readable bytes as well: `主机上`, "on the host", is `;N:g` and a `0A` in little endian. What helps is the position. UTF-16 has the `0A` of a line feed at every other position only, and so do the Chinese letters with one. Those that have it in between are from two Indian scripts, and they do not follow readable bytes. So there, four readable bytes are enough. The same goes for the ones in front of a `0D 0A`, since UTF-16 has a zero between those two. Everywhere else it takes 12, as many as the shortest line with a password has, `pwd=` and 8 characters

It would be simpler to count the `0A` bytes and compare them with the line breaks of the first reading. But that takes every emoji and every Chinese text for a mixed file, because the smiling face U+1F60A and `上` have a `0A` in them. `lookUp` takes "not in the list" for a failed lookup if the text is inexact.

**NotScanned** (`source.go`): Both sources embed a `gaps` struct, which collects file names by reason, and adds a line such as `3 compressed file(s), whose content has to be extracted first: a.zip, b.zip, c.tgz` for each. In a history scan the same file can turn up in a hundred commits, so the names are in a set. After the fifth name a line only says how many there are.

**splitIntoChunks** (`source.go`): Cuts the content into lines and turns every 50 of them into a `types.Chunk`. The caller passes a chunk that says where the content is from, and each piece is a copy of it with its own text and starting line number. Blank lines count, otherwise every finding after one would point at the wrong line. Pieces that are blank from the first line to the last are left out, except for the first one. The pipeline counts files by their chunks, and an empty `__init__.py` was read like any other file. `Above` has the last 10 lines of the piece before, for the detector to look up the name of a value.

**sendChunks** (`source.go`): Cuts every reading of a file into chunks and sends them into the channel, for the git source as well. It stops as soon as the context is cancelled. Without that `select`, a cancelled scan would block forever on a full channel that no worker reads from anymore.

**Why 50-line chunks?** This is a tradeoff between memory usage and detection accuracy. Larger chunks use more memory per worker. Smaller chunks might split a multi-line secret across two chunks. 50 lines is a practical middle ground: most secrets fit on a single line, and 50 lines is small enough to process quickly.

**isSkipped** (`source.go`): Says for both sources which files are not worth reading: paths on `GlobalPathAllowlist` and what the user excluded. `isExcluded` does the second part and checks each pattern in two ways:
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
    if seen[v] {
        continue
    }
    seen[v] = true

    if entry.Mode == filemode.Dir {
        err = seen.addTree(ctx, repo, v.hash, v.path+"/", visit)
    } else {
        err = visit(v, entry.Mode)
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
3. `addTree` runs for one commit after the other with the same `versions`. Every new one goes through `read`, which applies `isSkipped`, the size limit, and `decode`. The text is cut into 50-line chunks and sent with the SHA, author, and position of the commit

`read` is also where submodules end. For git a submodule is an entry with the mode `160000` and the hash of a commit in another repository, so there is nothing to read here. `read` adds it to the gaps.

**Where the history is cut off:** The oldest commit of a limited scan has parents that were not scanned. All of its files are new to the scan, so `--depth 1` finds a secret that has been there for years. The author of that commit did not necessarily write it, so `Author` stays empty. In a shallow clone the parents are not even there. Git lists the commits where the clone ends in `.git/shallow`, and `selectCommits` does not go past them.

`--depth 1` is your choice, but a shallow clone is often not. CI systems make one to save time. The scan then misses every secret that was deleted before the clone starts, and it looks like a scan of the whole history. So if `selectCommits` still wants commits when it gets to one from `.git/shallow`, and the clone does not have its parents, it adds a note to the gaps. If the scan got everything you asked for before that, it says nothing.

It is tempting to add the note only when the commits run out before `--depth` is reached. After a merge that is not enough. Say the clone ends at a commit from Monday on `main`, and a merged branch has commits from last month. A scan with `--depth 100` cannot see what is missing before Monday, so it fills up with commits from last month. It gets its 100 commits, but not the newest ones.

The note has a gap, because it takes the dates of the commits for right. If the clone ends at a commit from before the date in `--since`, the scan takes its missing parents for even older. That is wrong if the clock of the committer was slow. Then a parent can be new enough to belong to the scan, and nothing in the clone tells. The alternative would be a note about every clone that ends before that date. That is the usual case, for example if a job fetches the last 100 commits and scans the ones since yesterday, and a warning in every run is one that nobody reads. With `--depth`, a slow clock can only change which commits of a merged branch count as the newest.

**scanStaged**: For pre-commit scanning:
1. Adds all files of HEAD to a `versions` set
2. Reads the git index (staging area), which lists every file the next commit will have. It also has the files that `git add --intent-to-add` only announced, and those are left out
3. Sends the files whose version is not in the set. Those are the ones the commit adds or changes

`readIndex` looks at the variable `GIT_INDEX_FILE` first. `git commit -a` stages the files in a temporary index while the hook runs, and tells the hook with this variable where to find it. A hook that reads `.git/index` anyway sees the state before that and lets the secret through.

**Missing objects are errors:** go-git has a `TreeWalker` that looks like the obvious choice for `addTree`. There are two reasons not to use it. It stops with an error at file names such as `Icon\r`, which macOS creates and git accepts. And when a directory is missing from the object database, as in a clone made with `--filter`, it ends the walk as if there were no more files. A scanner has to tell "nothing found" from "not looked at", so `addTree` reads `Tree.Entries` itself, and every error names what could not be read.

## Detector (`internal/engine/detector.go`)

The detector is where rules meet content:

**Detect function flow:**
1. Call `splitLines` to split chunk content into lines. It returns two lists, the lines as they are and the lines that get a name from above
2. Call `registry.MatchKeywords` to get only relevant rules
3. Call `applyRules` for the first list. For each matched rule, for each line that has one of its keywords, it calls `search`:
   - Call `nextMatch` to run the pattern of the rule
   - Call `secretGroup` to find out which capture group has the secret
   - Call `accepts`. If the rule has an entropy threshold, it computes the entropy and turns the secret down if that is too low. Then it runs `FilterFinding`
   - Call `fits`. It goes by the name of the capture group. A text in quotes right behind `password =` always fits. The first of two texts in a row never does, as in `the user and password "bob" / "s3cretw0rd"`, because either of them can be the password. About other values it asks `IsCode`, `EndsCall`, `IsTranslation`, and `IsAddress`
   - If all checks pass, append to findings, and repeat with the rest of the line
4. Set aside what the allowlist from the config file drops
5. Leave out what a rule marked as `LastResort` found, if another rule found it before, or if it is a part of something that was set aside
6. Do the same for the second list, and keep what the first one does not have. Here `search` stops at the first match that starts in the line itself, because everything from there on was in the first list
7. Call `detectHighEntropy` on the same lines, whether or not a rule matched. It leaves out what is known by then

The allowlist comes last for a reason. If you allow `postgres://app:devpassword@localhost/app` and the detector simply forgot about it, `url-password` would find `devpassword` in there and know of no rule that has reported it already.

**splitLines function:** A line ends at a line break, and in binary files also at a zero byte. Programs contain few line breaks, but they end each text with a zero byte, and so do many other formats. Without that second rule, `DB_PASSWORD=s3cret-w0rd` and the text stored after it would become one long password. And the entropy scan only looks at lines with an assignment, but in a line of half a megabyte there is always a `=` somewhere, so every symbol name of a compiled program would count as assigned. For the 2,365 programs in `/usr/bin` of a Debian 13 system, that makes the difference between 12,400 findings and 241. The price is a key that was compiled into a program. Of `const char *key = "Zk3vQ9..."` only the value is left in there, without a name or a `=`, so the entropy scan passes it by. The warning about binary files says so. Zero bytes do not count for the line number, so it still fits what an editor shows.

**Two readings of a line:** Some values have their name on a line above. `nameFrom` returns what these lines say about a value, and the rules get to see both together, as if they were one line. That is a guess, and a wrong one does harm. Here the first line names the second one, and it is not the start of a value:

```python
# Database password:
"db_password": "s3cretw0rd",
```

Read as one line, `db_password` stands right behind `password:`. If that were the only reading, Portia would report the key and miss the password. So the line on its own always comes first, and the line above can add a finding, but never take one away. Two more things keep a wrong guess harmless. `has` only lets a finding pass if it stands in the line itself and not in the ones above. And the report takes its context from the line of the finding, whatever the rules have seen with it.

**nameAbove function:** In a Kubernetes manifest, the name of a variable and its value are on two lines:

```yaml
- name: DB_PASSWORD
  value: s3cretw0rd
```

A line that starts with `value:` or `default =` says nothing on its own. With the line of the name in front, the rules see `- name: DB_PASSWORD value: s3cretw0rd`. `nameAbove` finds that line. It is the nearest one above that starts with `name:` or `key:`, or that is indented less than the value, which is how `default = "..."` finds `variable "db_password" {` in Terraform. An option in quotes counts as a name too, because `parser.add_argument("--password", default="...")` often has one argument in each line, and so does a line with `--name` above one with `--value`. It looks up to 10 lines back. `Chunk.Above` has those lines if they are in the chunk before.

**opening function:** A formatter such as prettier or black moves a long text to a line of its own:

```js
const JWT_SECRET =
  "Zk3vQ9xLm2Rt7Yb8Nc4Wd6Hf1Jg5Kp0S";
```

`opening` returns the line above for a word in quotes if that line ends in `=` or `:`, or in the bracket that black adds, as in `token = (`. It does the same for an item of a list below an option, such as `- --requirepass`, for a single word in a YAML block, as below `password: |`, and for a cell of an HTML table below `<th>Password</th>`. Three things are left alone:
- *Several words.* Most of the long texts that end up there are messages, such as `"A password needs 8 or more characters"`
- *A key.* A word in quotes with a `:` or `=` behind it is one, as in the example with the comment
- *Several texts.* Below `// user and password:`, a line can say `'bob', 's3cretw0rd',`. Nothing tells which of them the password is, and the first one would be the wrong guess

The entropy scan looks for the `=` in the line above as well. In the second line of this example there is none. That is also why a YAML block counts below any key: a random string below `erlang-cookie: |` has no name that a rule knows, and the entropy scan finds it.

**commandAbove function:** A long command goes on behind a backslash, often with one option in each line:

```bash
curl -X POST https://acme.io/api \
  -H 'Accept: application/json' \
  -u bob:s3cretw0rd
```

The last line has a password in it, but no `curl`. With the command in front, the rules see `curl -X POST https://acme.io/api -u bob:s3cretw0rd`. `commandAbove` collects it from the lines above, as long as each of them ends in a backslash. It leaves out the ones that start with an option themselves. They say nothing about the `-u`, and a dozen headers would push it out of the 20 arguments that belong to a command.

**replacementsIn function** (`replacement.go`): A script sets a password in a file with a command such as `sed -i 's/^DB_PASSWORD=.*/DB_PASSWORD=s3cretw0rd/' .env`. To a pattern, the value starts behind the first `=`, which gives `.*/DB_PASSWORD=s3cretw0rd/`. A breach lookup would ask for a text that nobody has as a password, and call it clean. The command can write a line of any format, so another pattern would not do. Instead, `replacementsIn` finds the commands in a line, and `splitLines` hands the old and the new text of each to the rules as lines of their own. Then the rules see `DB_PASSWORD=s3cretw0rd`, as if they read the file that the command writes.

The whole line is read as well, because there can be more in it, as in `mysql -h "$(echo $H | sed 's/a/b/')" -u root -ps3cretw0rd`. What the rules find there is dropped if it cuts into a command. `cutsInto` goes by the position. A value that starts or ends in the middle of `s/old/new/` is a wrong one. A value with all of it inside can be right, because a random key can look like a command, as in `aws_secret_access_key = s/1HsPgOoZf/Xl3AvRL8O1BIRY/jJyfYqIhv78ZX`.

In `s/\(password=\).*/\1s3cretw0rd/`, the `\1` stands for the text in the brackets, so `textWritten` puts that in its place first. Other commands have the name somewhere else. In `/^DB_PASSWORD=/s/=.*/=s3cretw0rd/` it is in the address, and in `s/{{DB_PASSWORD}}/s3cretw0rd/` or `s/password_here/s3cretw0rd/` in the placeholder. `nameOf` finds it there. The mark does not have to be a slash. After `s`, a `|`, `#`, `@`, `~`, or `%` hardly ever means anything else. A `:`, `,`, `!`, `+`, `?`, or `^` often does, as in `"s:Body": "x:y"`, so those only count on a line that calls `sed` or `perl`.

**secretGroup function:**
```go
func secretGroup(loc []int, first int) int {
    if first > 0 {
        for group := first; 2*group < len(loc); group++ {
            if loc[2*group] >= 0 {
                return group
            }
        }
    }
    return 0
}
```

The `loc` slice from `FindStringSubmatchIndex` contains pairs of start/end indices for each capture group. Group 0 is the whole match (indices 0,1), group 1 is the first parenthesized group (indices 2,3), etc. A group that didn't participate in the match has negative indices. That is normal for a pattern with alternatives: `generic-password` has a group for each way to write a value, and each match fills one of them. So the function starts at the group that the rule names and returns the first one that participated. If there is none, the secret is the whole match.

**search function:** Finds what one rule has to report in one line. Three things about it are not obvious:
- *It goes on behind the secret, not behind the match.* A pattern often has to read on to know where a value ends. In `curl -d "old_password=xK9mP2vL5nQ8&password=Zk3vQ9xLm2Rt"`, the first value ends where `&password=` begins, so the match includes that name. A search that went on behind the match would start in the middle of the second parameter and miss it
- *It looks into a secret that was turned down.* In `PASSWORD="${PASSWORD:-s3cretw0rd}"`, the text in quotes is a template, and the default in it is a password. So the search starts again at the first character of the rejected text. It does that once: what it turns down in there is skipped as a whole. Without that limit, a line such as `pwd:pwd:pwd:...` with a thousand names would be read a thousand times, each time one name shorter
- *It does not always see the whole line.* Of two matches, a regular expression has to return the one that starts first. In `&pwd=x1;a=`, the `x1` is a match, but a longer one that starts at the `&` could still come, so the engine reads on to the end of the line to rule it out. If a file repeats those 10 characters for 1 MB, that is up to 1 MB of reading for each of 100,000 matches, which takes hours. So after 8 matches in a line, `nextMatch` only shows the pattern the next 256 bytes. If there is no match in them, it shows 16 times as much, and so on. A match that touches the end of a window proves nothing. The value can go on behind it, or there is only a match because the text was cut there, for example right behind a quote. So `nextMatch` tries again with one byte less, and then with a `<` behind the cut, because a value without quotes does not end there. Only if all three matches touch the end does it show more of the line. All of this takes seconds, and an ordinary line has too few matches to notice

**orSecrets function** (`orsecrets.go`): Nothing in a file says where some passwords end. The `}` in `{user: bob, password: s3cretw0rd}` closes the list, but it can just as well be the last character of the password. In `password: "bob:s3cretw0rd"`, there can be a user name in front of it, or the colon is a part of it. The finding has to settle for one text. `orSecrets` returns the others that the password can be:
- With what follows, up to the end of the word, if an unquoted value stops at a bracket or a mark such as `;`, `|`, or `&`. The same goes for a quote, unless `isOpen` finds the one that it closes. In `DB_PASSWORD=s3cretw0rd'!` there is none, so the quote is a part of the password
- With a sign right in front of it. `DB_PASSWORD=*s3cretw0rd` can start with the `*`, although Markdown puts one around a text in italics
- Without what may not belong to it: `bob:` in front, a second parameter such as `;Color=blue` behind, or punctuation around it
- Only up to the first `;`, `&`, `#`, `|`, `<`, or `>`, if there are no quotes or tags around the value. In `export PASSWORD=s3cretw0rd;./run.sh`, the next command starts there

A shell joins texts in quotes that touch each other. That is how a script puts a single quote into a text in single quotes: `'s3cretw0rd'"'"'!'` stands for `s3cretw0rd'!`. `orSecrets` does not work that out. It returns the whole word as it is written, and the lookup sees from the quotes in it that it cannot tell.

The finding carries them in `OrSecrets`, and both uses of it depend on that. A report hides all of them, so a wrong guess does not show a part of a password. A breach lookup asks for all of them, so a wrong guess does not call a password clean that nobody asked about. Texts of fewer than 8 characters are left out, since no rule takes one for a password.

**detectHighEntropy function:** Looks for random-looking strings on lines that contain an assignment, and skips what a rule already reported on the same line. `=` and `_` belong to the URL-safe base64 alphabet, so an unquoted `SESSION_ID=Zk3vQ9...` arrives as one token. `assignedValue` cuts the name off. Only the value is reported, and it has to look random on its own.

**isKnown function:** Decides whether a finding is new. A part of a secret that was found before is not, and neither is a longer text around it, so `isKnown` looks for one text inside of the other. That takes a comparison for each pair, and a data dump can be a single line with 40,000 random strings in it. All pairs would be 800 million. So exact repeats are looked up in a set, and for the rest `isKnown` only compares a text with the 1,000 longest of its line (`mostCompared`). A long one is the most likely to have another one in it, such as a database URL with its password. The limit can add a finding, such as a longer copy of a short string on a very long line, but it never hides one.

## Filter (`internal/engine/filter.go`)

The filter chain is the final defense against false positives:

**IsStopword**: Recognizes identifiers by the words they are made of:

```go
func IsStopword(secret string, extra []string) bool {
    lower := strings.ToLower(secret)
    if stopwords[lower] || containsWord(secret, extra) {
        return true
    }

    if !strings.Contains(secret, "/") &&
        (hasRandomPart(secret) || hasDigitAndSymbol(secret)) {
        return false
    }

    return slices.ContainsFunc(
        splitWords(lower),
        func(word string) bool { return stopwords[word] },
    )
}
```

`splitWords` splits on `_`, `-`, `.`, and `/`, and each part is looked up on its own. `module_controller_config` splits into ["module", "controller", "config"], all of which are stopwords. Searching for stopwords anywhere in the value would be simpler, but it would also drop `9tLdata7QwZx`, because "data" happens to be in it.

`hasRandomPart` keeps a real secret that contains a word. It looks for a part that switches between letters and digits at least twice, such as `Zp71mQ` in `Kx92-node-Zp71mQ`. Parts of identifiers rarely do that: `v2` and `sha256` switch once. `hasDigitAndSymbol` keeps `Backup-Server-2024!`. No identifier looks like that, but it is just what a password policy asks for. A value with a slash is a path or a URL, where a random part is only an ID and a `#` starts a fragment, so there neither of them helps.

**IsTemplated** recognizes what is filled in later: variables such as `${DB_PASSWORD}`, shell commands such as `$(openssl rand -hex 16)`, references to a vault such as `@Microsoft.KeyVault(SecretUri=...)`, and code. A program that builds a query has `"SET PASSWORD = '" + password + "'"` in it. To a pattern that looks for a text in single quotes, `" + password + "` is one. No password starts with a quote, a blank, and a plus sign, so the start of the value is enough to tell. For a shell command it has to be enough: in `PASSWORD="$(aws ssm get-parameter --name "$NAME")"`, the value ends at the second quote, and the rest of the command is missing. There is one exception. In `"SET PASSWORD = '" + "s3cretw0rd" + "'"`, a password does stand between the operators. So a quote right behind the first one keeps the finding. Minified JavaScript has no blanks, as in `"&password="+e.password+"&lang=en"`, and PHP has a `.` in place of the plus sign. Then the start is not enough, because a random password can begin with a symbol as well. The rest has to look like code too: a variable of PHP, an operator at the other end, or a call.

**IsReference** recognizes values that say where a secret is kept: paths, URLs, and dotted names such as `settings.db.password`. The shape alone doesn't tell a dotted name from a password, because `Winter.2024` and `john.smith1980` look the same. What tells them apart is that the last part of a reference names the thing it refers to. So `secretNamePattern` has to match there. A path or a URL with a random part in it is no reference either, because that part can be a token, as in `https://acme.io/hook?sig=Zk3vQ9xL`. The port does not count as one. Otherwise `proxy_pass: http://127.0.0.1:8080` would be a password, since `pass` is a name for one and nginx uses it for the address of a server.

**IsPlaceholder** checks `GlobalValueAllowlist`, and then values in brackets. `<your token>`, `[YOUR-PASSWORD]`, `{password}`, and `{2}` are placeholders. `{xK9m;P2vL!5nQ8}` is not: ODBC connection strings put a password in braces when it contains symbols. `isBracketedDescription` takes a value for a secret if there is a symbol in the middle of a word or a random word in it. A symbol at the start is no such sign, since that is how templates mark a variable, as in `{$password}` and `{%s}`.

**FilterFinding orchestration:**
```
IsPlaceholder(secret)  → true = skip
IsTemplated(secret)    → true = skip
IsReference(secret)    → true = skip, unless the rule has a fixed format
promptPattern          → match = skip, unless the rule has a fixed format
isAnotherName(finding) → true = skip, unless the rule has a fixed format
IsStopword(secret)     → true = skip, unless the rule has a fixed format
GlobalPathAllowlist    → match = skip
rule.Allowlist         → match = skip
All checks pass        → finding is real
```

Each layer is independent. A finding only needs to be caught by one layer to be filtered out.

A rule has a fixed format if it has a pattern and no entropy threshold. `github_pat_...` starts with a dictionary word, and a database URL is a URL, so the checks that look at the wording of a value would drop exactly what those rules are for.

`promptPattern` is for the texts that a program asks with. `promptPassword = "Master password: "` has a name, an assignment, and a text in quotes like any password in a config file. What gives it away is the colon at the end. A random password can end in one too, so the pattern only matches a text without a digit.

`isAnotherName` is for a value with another name and its sign in it. In `sed "/^DB_PASSWORD=/c\DB_PASSWORD=s3cretw0rd"`, the first `=` belongs to the line that is looked for, and the password is behind the second one. If the filter turns the whole down, `search` finds the password in it. In quotes, a password is what somebody has chosen. `password = "deploy-token:Winter2024!"` is one as a whole, and a scanner that takes `deploy-token` for a name reports half of it or nothing. Nobody chooses a token or a key, so there a name counts in quotes as well: `'urn:ietf:params:oauth:token-type:jwt'` only names a kind of token. It also counts in a text with blanks, which is how the completion of a shell describes an option. Backticks have one more case: ``Password HashedPassword `gorm:"size:255"` `` declares a field in Go. The text is its tag, but it stands behind a word that ends in `Password`, like the password in a README.

`IsTranslation` is not in this list, because it depends on where a value is. The messages of a Java program are in files with lines such as `password=Contrase\u00f1a`. Without quotes a value needs a digit, and all digits in there belong to the letter `ñ`. So the function decodes the escapes and drops the value if the result is a word. `Winter\u0026Sun` stays, because `\u0026` is not a letter but a `&`. In `password = "Stra\u00dfenbahn"` it makes no difference, because a text in quotes needs no digit. So the detector asks it in `fits`, where it knows which form has matched.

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

`findHash` goes through the lines and checks if any suffix matches ours. If so, the secret was found in a breach, unless the count is 0. That marks the entries that were only added as padding.

**Is it an answer at all?** No match is good news, so it has to be real. The status 200 only says that someone answered. If a company proxy sends a web page instead of the list, there is no match in it either. So `Check` returns an error for anything but a complete answer, and an answer has to pass three tests:
- *Every line is a hash and a count.* `entryPattern` asks for 35 hex digits, a colon, and a number. A web page or a JSON message fails on its first line.
- *There are at least 800 lines.* The API promises that for requests with `Add-Padding`. An empty answer has none.
- *It has an end.* If the connection breaks, `bufio.Scanner` hands out the piece of the line it has, and a count of 12345 arrives as 123. `scanner.Err()` after the loop reports that, but only if the server said how much was to come. HTTP/1.1 does so with a length or with chunks, and HTTP/2 marks the end. A server can also leave that out and close the connection when it is done. Then a broken connection looks like a finished response, so `endsWithConnection` turns those down.

One case is left. If a proxy cuts the list after 800 or more complete lines and announces the shorter length, nothing gives it away.

**Failed lookups:** `checkHIBP` in `internal/cli/scan.go` marks the finding with `HIBPError` and counts it in `HIBPFailed`, so a failed lookup never shows up as "not found in breaches". It also counts the failures for each reason, and every reason becomes a warning. With only one of them, a single password in Latin-1 could hide that the proxy refused all the other lookups.

Some secrets fail because of what they are:
- *Not in UTF-8.* The API lists the hashes of UTF-8 text. For a password with an `ü` in a Latin-1 file, the client would hash other bytes, not find them, and call a password clean that may be known to everyone. So `Check` returns an error before it makes any request
- *Written in another way.* `Kr\u00e4uter24` in a JSON file stands for `Kräuter24`, but in an `.env` file it can be what it says. The same goes for `$$` in a Docker Compose file, `%%` in an INI file, `''` in YAML, `'"'"'` in a shell, and a backtick with a `$` behind it in PowerShell, which stand for a single character. A `$YEAR` or `${NAME}` stands for something that is not in the file at all. `escapePattern` knows these forms, but it cannot know what kind of file it is. So `Check` looks up the text as it is written. If the API lists it, the password was breached. If not, the real one may be another text, and that is an error as well
- *More than the password.* Without quotes, a rule can take too much. In `?password=root123&useSSL=false`, the value is too short for the form that ends at the next parameter, so the finding is `root123&useSSL=false`. `escapePattern` knows what the start of a second parameter looks like as well, and such a text only counts if the API lists it. The same goes for formatting that got into a password from the text around it: the `**` of a bold text in Markdown, a typographic quote, or an invisible character, such as the non-breaking space that comes along when somebody copies a password from a web page. In `bob:hunter2`, `bob` can be a user or a part of the password. `Check` looks up both `bob:hunter2` and `hunter2`. If only the short one is listed, that is no proof, because the API knows most short words, so the lookup fails
- *Inexact.* `lookUp` treats a secret from a binary, compressed, or mixed file in the same way

**More than one text:** `lookUp` in `scan.go` calls `Check` for the secret and for each text in `OrSecrets`. If the API lists any of them, the password was breached. Only if every lookup had a clear answer, and none of them was a match, does the report say "not found in breaches". One text that is unclear is enough for a failed lookup.

One way of writing a password can be undone without a doubt. A Kubernetes Secret has its values in Base64, and `fromBase64` returns the text that such a value stands for, if it is text at all. `Check` then looks up both, and the password counts as breached if the API lists either of them.

**Who gets to see the prefix:** The address of a request ends in the hash prefix, so the client makes sure that it goes to the API and nowhere else:
- *No redirects.* An `http.Client` follows them, and tells the next server in the `Referer` header where it came from. So `doQuery` hands its request to an `http.Transport`, which only does the one request. `http.ErrUseLastResponse` would be the obvious way to stop a client, but it comes too late: the client reads the `Location` header first, and if that is not a valid URL, it quotes it in an error. The timeout is what the client had to offer, and `context.WithTimeout` does the same
- *No quotes.* A web page can repeat the address, and `net/http` puts what it cannot read of an answer into its errors, as in `malformed HTTP response "..."`. Errors end up in logs and reports, so `hide` takes the prefix out of them. It also takes out the address of your own computer in `read tcp 192.0.2.10:50001->192.0.2.20:443`. It is no secret, but its port is a new one for every connection, and `checkHIBP` could not count the same reason twice
- *No idle connections.* If more data arrives on one, `net/http` writes it to stderr by itself. With `MaxIdleConnsPerHost` at -1 the transport keeps none. HTTP/2 is not affected, because its requests share one connection anyway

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

**Masks** (`mask.go`): A report shows nothing of a password, however long it is. People make up passwords, and whoever knows the first and last letters of one can guess the rest. A key or a token is random, and its ends help to tell which one it is. The report shows the first and last 6 characters of it from a length of 24, the first and last 4 from a length of 16, and nothing of a shorter one. That is never more than half. But a long secret can have a short one in it, and nothing of that should be readable either:
- *A URL.* `postgres://app:s3cretw0rd@db` has 28 characters, and the last 6 of them are `0rd@db`. So `hiddenPart` shows nothing of a URL but the start of its scheme
- *A list of parameters.* In `a1b2c3d4&useSSL=false`, the token may be the first 8 characters. So the end of such a value is hidden, and its start as well if there are fewer than 16 characters in front of the second parameter
- *A user in front.* `API_TOKEN="bob@db.acme.io:s3cretw0rd"` ends in a password. So the end is hidden if fewer than 16 characters follow the last colon
- *Two findings that overlap.* A password of 10 characters can also be the start of a longer key on the same line. So `masker` looks for every secret of the scan at every place of a line, and hides a character if one of them does not show it. The mask of a secret is its part of the masked line
- *A password that may be longer.* `masker` looks for the texts in `OrSecrets` like for any other password. In `{user: bob, password: s3cretw0rd}`, that hides the `}` as well

**Context** (`around` in `mask.go`): It is tempting to print the whole line with the secrets masked, because it helps to recognize the place. But a mask only hides what a rule has found. In `<password>correcthorse</password><password>s3cretw0rd</password>`, that is the second password. The first one has no digit, so Portia takes it for a label, and the line would show it. It can also stand behind the finding, as in `mysqladmin -u root -ps3cretw0rd password correcthorse`. So the report shows one word of the line, the one right in front of the secret, and that only if `isName` takes it for a name:
- A word with a `:` or `=` behind it is a name
- So is the word that the rule of this finding went by, such as `--password` in `tool --password s3cretw0rd`. The match of the finding starts there, and `isName` compares it with the line. A word in quotes does not count, because it can be a value, as in `<password old="correcthorse">s3cretw0rd</password>`

A rule for a format such as `ghp_...` goes by nothing in front of the key, and neither does the entropy scan. In `("bob", "correcthorse"), "0a721bdc92f27d7fb23b87a445ec562f"`, the word in front is a password, and the report leaves it out.

If there are several passwords on a line, `context` goes by the first one, because a second finding behind it can be a wrong guess.

A line is masked once and not once for each finding. A JSON dump can be one line of 500 KB with thousands of tokens in it, and going through all of it again for every token would take half a minute. The same trap has two more doors. If a database URL is hidden to its end and has the tokens in it, each of them would walk to that end, so a `maskedLine` keeps what is hidden as spans and not letter by letter. And one line can have several texts, such as the ones between two zero bytes or the two sides of a `sed` replacement. Their findings come in turns, so the masker keeps all texts of the current line and not only the last one.

**Terminal reporter** (`terminal.go`):
- Sorts findings by severity (CRITICAL first), and keeps the order of commit, file, and line among equals. That takes `sort.SliceStable`, since `sort.Slice` shuffles them
- Colors: bold red for CRITICAL, red for HIGH, yellow for MEDIUM, blue for LOW
- Prints the name in front of the secret for context, as in `...DB_PASSWORD=**********...`
- Prints file names, context, secrets, and authors with `ui.Printable`. It writes invisible characters out as escapes, such as `\x1b`. A terminal obeys them otherwise: a file name with `\x1b[9A\x1b[0J` in it moves the cursor up nine lines and erases everything from there on, including the finding
- Truncates commit SHAs to 8 characters for readability
- Shows entropy values when present
- Shows HIBP breach status and count when checked, and says when a lookup failed
- Counts the warnings of the scan in the summary. If there are some and no findings, the verdict is "No secrets detected in what was scanned"

**JSON reporter** (`json.go`):
- Produces a JSON object with `findings` array and `summary` object, and a `warnings` array of strings if there are any
- Each finding has: rule_id, description, severity, secret (masked), entropy, file, line, commit, author, hibp_status, breach_count
- Summary has: total_files, total_findings, total_rules, duration, hibp_checked, hibp_breached, hibp_failed
- Leaves out keys that have no value, such as `commit` in a directory scan

**SARIF reporter** (`sarif.go`):
- Produces SARIF v2.1.0 compliant JSON
- Maps Portia severity to SARIF levels: CRITICAL/HIGH = "error", MEDIUM = "warning", LOW = "note"
- Each finding becomes a SARIF `result` with `ruleId`, `message`, `level`, and `locations`
- The file in a location is a URI, not a path. `url.URL{Path: ...}.String()` escapes what has a meaning there: `c#1.py` becomes `c%231.py`, because `c#1.py` as a URI is position `1.py` in a file named `c`
- Rule definitions are included in the `tool.driver.rules` array
- Custom properties go in `result.properties`: `commit`, `entropy`, `hibp_breached`, `breach_count`, and `hibp_failed`. The secret itself is left out, masked or not. `hibp_breached` is `false` for a password that was looked up and not found. Without it, that result would look like one that nobody looked up
- `results` is an empty array when nothing was found. A nil slice would be encoded as `null`, which the SARIF schema rejects
- Warnings go in `invocations[0].toolExecutionNotifications`. The schema wants `executionSuccessful` next to them, and that is true: the scan finished, it only has something to say about what it did not see
