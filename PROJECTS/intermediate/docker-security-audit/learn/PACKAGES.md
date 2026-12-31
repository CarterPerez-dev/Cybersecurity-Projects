# Package Guide

What each package does, with the code that matters most in it. Use it to look something up while you read the other documents. [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) explains why the parts fit together the way they do.

## Directory Layout

```
cmd/docksec/          Entry point and CLI commands
internal/
  analyzer/           Security checks for different target types
  benchmark/          CIS Docker Benchmark control definitions
  config/             Runtime configuration and constants
  docker/             Docker SDK wrapper, and a fake daemon for tests
  finding/            The Finding type and severity levels
  parser/             Dockerfile and compose file parsers
  report/             Output formatters (terminal, JSON, SARIF, JUnit)
  rules/              Security rule data (capabilities, paths, secrets)
  scanner/            Orchestration layer that ties everything together
tests/                Fixture files and the tests that scan them
```

## cmd/docksec

The CLI is built with Cobra. All commands are in `main.go`: `scan`, `version`, and `benchmark` with `list` and `show`.

`newScanCmd` binds every flag to a field of a `config.Config`. When the command runs, `runScan` hands that config to a `Scanner`:

```go
func runScan(ctx context.Context, cfg *config.Config) (err error) {
    s, err := scanner.New(cfg)
    if err != nil {
        return fmt.Errorf("initializing scanner: %w", err)
    }
    // ...
    return s.Run(ctx)
}
```

`run` turns the result into an exit code. Only a `scanner.ExitError` means that findings reached `--fail-on`. Every other error exits with 2.

The version is a variable that the build overwrites:

```go
var (
    version   = unreleased
    commit    = "none"
    buildDate = "unknown"
)
```

`just build` and the Dockerfile pass `-ldflags "-X main.version=..."`, and the linker replaces the value. `go install` has no such step, but Go stores the version of the module it installed in the binary, and `debug.ReadBuildInfo` reads it back.

## internal/scanner

This is the orchestration layer. It creates analyzers based on config, runs them concurrently, collects findings, filters them, and sends them to a reporter.

The concurrency model is an `errgroup` with a limit:

```go
var g errgroup.Group
g.SetLimit(min(s.cfg.Workers, config.MaxWorkers))

results := make([]analyzer.Result, len(analyzers))
for i, a := range analyzers {
    g.Go(func() error {
        results[i] = s.runAnalyzer(ctx, a)
        return nil
    })
}
_ = g.Wait()
```

One analyzer is one unit of work: all containers, all images, the daemon, or one file. `--workers` limits how many of them run at once.

A `Result` holds the findings and the error of one analyzer. An analyzer that fails does not stop the others: its error goes into the report, and the scan exits with 2.

The two filters work at different points. `--cis` is applied before the `--fail-on` check, `--severity` only to the report. A severity you chose not to look at still fails the build. Both filters keep what they take out in `Content.LeftOut`, and the report says how much that is. The containers that a name pattern skips are in there too, but only as a number, because nobody looked at them.

## internal/analyzer

Each analyzer implements this interface:

```go
type Analyzer interface {
    Name() string
    Controls() []string
    Analyze(ctx context.Context) (finding.Collection, error)
}
```

`Controls` lists the CIS controls the analyzer checks. The scanner uses it to refuse a `--cis` value that nothing in the scan checks. An analyzer that leaves out targets because of an option also has the method of the `Skipper` interface, which says how many those were. So far, only the container analyzer does.

There are five implementations:

| File | Target | What it checks |
|------|--------|----------------|
| container.go | Containers, running or stopped | Privileged mode, capabilities, bind mounts, sharing the host's network, PID, IPC, or UTS namespace, AppArmor, seccomp, no-new-privileges, memory, CPU, and PIDs limits, read-only root filesystem |
| image.go | Local images | User, HEALTHCHECK, secrets in variables and in the build history, exposed privileged ports |
| daemon.go | Docker daemon | Insecure registries, default seccomp profile, user namespace remapping, live restore, experimental features, logging driver, and whether it can limit the resources of containers at all |
| dockerfile.go | Dockerfiles | USER, HEALTHCHECK, ADD where COPY would do or without a checksum for a download, secrets, unpinned base images, downloads that go straight to a shell, sudo |
| compose.go | Compose files | Services, their init containers, and jobs. The same settings as for containers, except no-new-privileges and what depends on the daemon, and also the user, `use_api_socket`, hardcoded secrets, and published ports that are below 1024 or open on every network interface. A service with a `provider` and none of `image`, `build`, and `extends` is not asked for limits, a user, or a read-only root filesystem. Of the hooks `post_start`, `pre_stop`, and `exec` in `develop.watch`: privileged mode, root, and hardcoded secrets |

What is not in the table is not checked. The daemon analyzer does not look at traffic between containers on the default bridge, for example. That setting is not in `docker info`, and [Challenge 2.1](./04-CHALLENGES.md) shows where to find it.

The container analyzer is the most complex. It lists all containers, inspects each one the name filters select, and runs checks:

```go
func (a *ContainerAnalyzer) Analyze(ctx context.Context) (finding.Collection, error) {
    containers, err := a.client.ListContainers(ctx, true)
    // ...
    a.readDefaults(ctx)

    var findings finding.Collection
    failures := a.reportMissing(containers)
    for _, c := range containers {
        if a.skip(c.Names) {
            continue
        }

        info, err := a.client.InspectContainer(ctx, c.ID)
        if errdefs.IsNotFound(err) {
            continue  // Removed since it was listed
        }
        if err != nil {
            failures = append(failures, err)
            continue
        }
        findings = append(findings, a.analyzeContainer(info)...)
    }
    return findings, errors.Join(failures...)
}

func (a *ContainerAnalyzer) analyzeContainer(info container.InspectResponse) finding.Collection {
    // Each method checks one thing
    findings = append(findings, a.checkPrivileged(target, info)...)
    findings = append(findings, a.checkCapabilities(target, info)...)
    findings = append(findings, a.checkMounts(target, info)...)
    // ...
}
```

Each check looks up the relevant CIS control for metadata:

```go
func (a *ContainerAnalyzer) checkPrivileged(...) finding.Collection {
    // ...
    if info.HostConfig.Privileged {
        control, _ := benchmark.Get("5.5")
        f := finding.New("CIS-5.5", control.Title, finding.SeverityCritical, target).
            WithDescription(control.Description).
            // ...
            WithCISControl(control.ToCISControl())
        findings = append(findings, f)
    }
    return findings
}
```

## internal/benchmark

Contains all 117 CIS Docker Benchmark v1.6.0 controls as Go structs. They register themselves during init:

```go
func init() {
    registerHostControls()
    registerDaemonControls()
    // ...
}

func registerContainerRuntimeControls() {
    // ...
    Register(Control{
        ID:          "5.5",
        Section:     "Container Runtime",
        Title:       "Ensure that privileged containers are not used",
        Severity:    finding.SeverityCritical,
        Description: "Privileged containers have all Linux kernel capabilities...",
        Remediation: "Do not run containers with --privileged flag...",
        Scored:      true,
        Level:       1,
        // ...
    })
}
```

The global registry allows lookup by ID, and `All` returns every control in the order of the numbers:

```go
control, ok := benchmark.Get("5.5")
controls := benchmark.All()  // ..., 5.9, 5.10, ...
```

This keeps rule metadata in one place. If CIS rewords a control, you change the registry, not every analyzer. If CIS renumbers controls, the IDs in the analyzers have to move too. `controls_test.go` has all 117 published numbers with their titles, so a mix-up fails the tests.

CIS does not rate its controls, so `Severity` is this project's own. For a control that an analyzer checks, it is the highest severity a finding can get. `docksec benchmark show 5.6` therefore prints CRITICAL, although a mount of `/var/log` is only MEDIUM. `TestAnalyzers_SeverityMatchesControl` keeps the registry and the analyzers together.

The texts contain commands, and Docker changes its commands. `testdata/docker-29.txt` has one line for each command the texts use, with all of its options, short and long:

```
docker swarm leave: -f --force
```

`TestControls_CommandsExistInDocker29` looks up every `docker` and `dockerd` command there, with its options, whether it is in a description or in a remediation. It leaves out the commands of other programs, such as `cosign`. If your text uses a new Docker command, add its line with the options that `docker <command> --help` prints.

## internal/finding

The Finding struct carries everything about a discovered issue:

```go
type Finding struct {
    ID          string       // Hash that stays the same between scans
    RuleID      string       // CIS control ID, or DS-... for docksec's own rules
    Title       string       // Short description
    Description string       // Full explanation
    Severity    Severity     // INFO, LOW, MEDIUM, HIGH, CRITICAL
    Category    string       // Container Runtime, Dockerfile, etc.
    Target      Target       // What was scanned
    Location    *Location    // For files: path and line number
    Remediation string       // How to fix it
    References  []string     // Documentation links
    CISControl  *CISControl  // Original benchmark control
    Timestamp   time.Time    // When discovered
}
```

Findings are created with a builder pattern:

```go
f := finding.New("CIS-5.5", "Privileged container", finding.SeverityCritical, target).
    WithDescription("...").
    WithRemediation("...").
    WithReferences("https://...")
```

The ID is a hash of the rule, title, target, and location. This makes findings stable across scans:

```go
func (f *Finding) generateID() string {
    data := fmt.Sprintf("%s|%s|%s|%s|%s",
        f.RuleID, f.Title, f.Target.Type, f.Target.Name, f.Target.ID)
    if f.Location != nil {
        data += fmt.Sprintf("|%s:%d", f.Location.Path, f.Location.Line)
    }
    hash := sha256.Sum256([]byte(data))
    return hex.EncodeToString(hash[:8])
}
```

Same issue on same target produces same ID. Useful for tracking remediation over time.

The title is part of the hash because one rule can fire several times on one container. Two dangerous mounts are both CIS-5.6 and differ only in the path, so the path has to be in the title. `New` cuts a title after 1,000 bytes, because names and paths come from the scanned files, and those can be hostile.

`ShortID` cuts an ID to the 12 digits `docker ps` and `docker images` show. An image ID starts with `sha256:`, which is the same for every image, so that part goes first.

## internal/rules

Contains security rule data organized by category:

### capabilities.go

Maps all 41 Linux capabilities, and Docker's `ALL` shorthand as `CAP_ALL`, to severity and descriptions:

```go
var Capabilities = map[string]CapabilityInfo{
    "CAP_SYS_ADMIN": {
        Severity:    finding.SeverityCritical,
        Description: "Perform a range of system administration operations. Effectively root - mount filesystems, quotas, namespaces, etc.",
    },
    "CAP_NET_RAW": {
        Severity:    finding.SeverityMedium,
        Description: "Use RAW and PACKET sockets. Craft arbitrary packets, ARP/DNS spoofing, packet sniffing.",
    },
    // ...
}
```

Docker accepts `sys_admin`, `SYS_ADMIN`, and `CAP_SYS_ADMIN` for the same thing. `GetCapabilityInfo` brings a name into the form of the map before it looks it up:

```go
rules.GetCapabilityInfo("sys_admin")  // the CAP_SYS_ADMIN entry, true
rules.GetCapabilityInfo("ALL")        // the CAP_ALL entry, true
rules.GetCapabilityInfo("SYS_MAGIC")  // empty, false
```

### paths.go

Catalogs 200+ sensitive host paths with severity and descriptions. Container runtime sockets have their own map, because mounting one breaks a different CIS control:

```go
var DockerSocketPaths = map[string]PathInfo{
    "/run/docker.sock": {
        Severity:    finding.SeverityCritical,
        Description: "Docker daemon socket. Full control over Docker, container escape possible.",
    },
    // ...
}

var SensitiveHostPaths = map[string]PathInfo{
    "/etc/shadow": {
        Severity:    finding.SeverityCritical,
        Description: "Password hashes. Direct credential access.",
    },
    // ...
}
```

On current Linux distributions `/var/run` is a symlink to `/run`. `normalizePath` rewrites it before the lookup, so the maps hold each path once.

A path that is not in the maps gets the entry of the closest directory above it that is:

```go
func nearestEntry(normalized string) (PathInfo, bool) {
    if info, isListed := listedPaths[normalized]; isListed {
        return info, true
    }
    parent := path.Dir(normalized)
    if parent == "/" || parent == normalized {
        return PathInfo{}, false
    }
    return nearestEntry(parent)
}
```

So `/etc/foo` matches because of `/etc`, and `/etc/docker/daemon.json` is rated like `/etc/docker`. The search ends below `/`, because otherwise every path on the host would match.

An entry can also make a file less important than its directory. `/etc` is CRITICAL, but mounting `/etc/localtime` only shares the time zone, so that file has an entry of its own that says LOW.

Mounting a directory also mounts what is inside it. `GetPathInfo` therefore rates `/run` as CRITICAL: the Docker socket is in there.

### secrets.go

Pattern matching for secrets in Dockerfiles, compose files, and images:

```go
var SecretPatterns = []SecretPattern{
    {
        Type:        SecretTypeAWSKey,
        Pattern:     regexp.MustCompile(`\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b`),
        Description: "AWS Access Key ID",
    },
    {
        Type:        SecretTypeGitHub,
        Pattern:     regexp.MustCompile(`(?i)(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{36,255}`),
        Description: "GitHub Personal Access Token",
    },
    // 100+ more patterns
}
```

`secret_examples_test.go` has a made-up example for every pattern, in the form the provider hands out. If you delete a pattern, or change it so that it misses that form, a test fails.

Also includes entropy calculation for detecting random strings that might be secrets:

```go
func CalculateEntropy(s string) float64 {
    // ...
    freq := make(map[rune]float64)
    for _, c := range s {
        freq[c]++
    }
    length := float64(len(s))
    var entropy float64
    for _, count := range freq {
        p := count / length
        entropy -= p * math.Log2(p)
    }
    return entropy
}
```

High entropy strings (random characters) are likely secrets. Low entropy strings (repeated patterns) are not. A URL or a `JAVA_OPTS` value can score high too, so `IsHighEntropyString` ignores values that contain spaces, colons, or variables. A short token cannot score high at all, so the function also looks at how often a value changes between upper case, lower case, and digits. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) has the details.

Most passwords match no pattern and are too short for entropy. The name of the variable gives them away:

```go
rules.IsSensitiveEnvName("DB_PASSWORD")             // true
rules.IsSensitiveEnvName("PASSWORD_MIN_LENGTH")     // false, a setting
rules.IsSensitiveEnvName("POSTGRES_PASSWORD_FILE")  // false, a file name
rules.IsSensitiveEnvName("DATABASE_URL")            // true, listed in SensitiveEnvNames
rules.IsSensitiveEnvName("AZURE_TENANT_ID")         // false, an identifier
rules.MayBeSecret("hunter2")                        // true
rules.MayBeSecret("true")                           // false, a switch
rules.MayBeSecret("redis://redis:6379")             // false, an address
rules.MayBeSecret("redis://:hunter2@redis:6379")    // true, it has a password
```

`MayBeSecret` needs the complete value. `HoldsCredential` also works with what is left when a part is unknown. In a compose file, `postgres://${DB_USER}:hunter2@db/app` has a password in it, whoever the user is.

### downloads.go

`RunsDownload` recognizes shell commands that execute what they download:

```go
rules.RunsDownload("curl -fsSL https://example.com/install.sh | sh")   // true
rules.RunsDownload(`bash -c "$(wget -qO- https://example.com/i.sh)"`)  // true
rules.RunsDownload("curl -fsSL https://example.com/app.tgz | tar xz")  // false
rules.RunsDownload("echo 'curl https://example.com/i.sh | sh'")        // false, a text
```

### sudo.go

`UsesSudo` recognizes shell commands that run sudo, and not those that only name it:

```go
rules.UsesSudo("cd /src && sudo make install")     // true
rules.UsesSudo(`bash -c "sudo make install"`)      // true
rules.UsesSudo("apt-get install -y sudo curl")     // false, a package
rules.UsesSudo(`echo "run: sudo make" > /README`)  // false, a text
```

### shell.go and programs.go

Neither of the two rules searches the text. They ask `anyCommand` a question about every command of the script, including the commands in scripts that other commands run:

```go
func RunsDownload(script string) bool {
    return anyCommand(script, func(words []string, isRun bool) bool {
        program := slices.IndexFunc(words, downloads)
        return isRun && program >= 0 && program < len(words)-1
    })
}
```

`words` is the command without its quotes. `isRun` is true if a shell or an interpreter reads what the command prints, and takes it for its program.

`shell.go` parses the script with the package `syntax` from [mvdan.cc/sh](https://github.com/mvdan/sh), which `shfmt` is built on, and visits the syntax tree. `programs.go` knows how programs treat their arguments. `starters` lists those that run another one, such as `env` and `xargs`, with their options that take a value. If a build uses `sudo` behind a program that is not in there, add it. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) explains why a regular expression is not enough here.

## internal/parser

### dockerfile.go and buildargs.go

Parses Dockerfiles into an AST using BuildKit's parser:

```go
func ParseDockerfileReader(path string, r io.Reader) (*DockerfileAST, error) {
    result, err := parser.Parse(r)
    // ...

    ast := &DockerfileAST{
        Path: path,
        Root: result.AST,
    }

    ast.extractStructure()

    return ast, nil
}
```

`extractStructure` fills the `Commands` and `Stages` slices. The AST has helpers for common queries:

```go
ast.GetInstructions("ENV")           // All ENV instructions
ast.EffectiveCommands("USER")        // The USER the final image runs with
ast.FinalStage()                     // For multi-stage builds
```

`EffectiveCommands` follows `FROM <stage>` back to the stage it names, because an image inherits `USER` and `HEALTHCHECK` from the one it is built on. It returns several results if the platform decides which stage that is, as in `FROM base-${TARGETARCH}`, and `nil` for an image without the instruction.

The `Script` of a `RUN` command is what the build gives to the shell. `RUN <<EOF` hands over the text of the heredoc. In `RUN bash <<EOF && echo done`, the shell gets the line and the text, and `Script` has both, the way BuildKit puts them back together.

`buildargs.go` keeps track of `ARG` and `ENV`. With it, each `Stage` has its `Base` image with the defaults of build arguments filled in, so `FROM ${BASE}` is checked like any other image. `USER ${APP_USER}` is checked like any other user, and `ADD ${SOURCE} /` like any other source. `ADD --checksum=$SUM` counts as a checksum only if `SUM` has a value. A variable that no line of the file sets stays in the text, because the base image can set it.

### composetree.go and interpolate.go

Compose files rarely spell everything out. Services share settings through anchors and merge keys, and take values from variables with inline defaults:

```yaml
x-base: &base
  privileged: ${PRIVILEGED:-true}

services:
  web:
    <<: *base
    image: nginx:1.29
```

`ParseComposeTree` resolves all of that and returns plain `yaml.Node` trees, so a check for `privileged` only has to look at the service. Every node keeps the line it was written on, so the finding for `web` points at the `privileged` line under `x-base`.

It returns two trees, because an override file can remove a setting with the tag `!reset`. `Used` does not have the value behind the tag, and the checks run on this one. `Written` has it. The search for secrets needs both, because a password that was removed is still in the file.

A file with several YAML documents, separated by `---`, is an error. Compose merges them, the later ones over the earlier ones, so reading only the first would miss whatever the others change.

A file with more than `maxValues` values is an error too. `countValues` counts everything behind an alias again for each alias, because that is how often the checks come across it. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) shows what a small file could do otherwise.

`include` and `extends: {file: ...}` name other files, and docksec does not read those. `includedFiles` and `extendedFiles` in `internal/analyzer/compose.go` collect the names. The analyzer returns an error for each one, next to the findings for the services it can see. `MergeAdvice` is the text that tells the user what to scan instead.

### compose.go

A port can be a string or a mapping:

```yaml
ports:
  - "127.0.0.1:8080:80"
  - target: 80
    published: 8080
    host_ip: 127.0.0.1
```

`ParsePorts` turns both into the same `PortMapping`, so the check for privileged ports exists once. So does the one for ports that are open to everybody, `IsOnEveryInterface`. It is true for `0.0.0.0`, and also if a mapping names no address, because Docker then uses all of them. Volumes have two forms as well. `bindSource` in `internal/analyzer/compose.go` reads them, because the checks only need the host path. It does not look at the `type` of a mount. In the merged file that `docker compose config --no-interpolate --no-path-resolution` prints, `$HOME/.ssh:/root/.ssh` has the type `volume`, because Compose has not filled in `$HOME`.

## internal/docker

Wraps the Docker SDK with timeout handling:

```go
type Client struct {
    api *client.Client
}

func (c *Client) InspectContainer(ctx context.Context, containerID string) (container.InspectResponse, error) {
    inspectCtx, cancel := context.WithTimeout(ctx, config.InspectTimeout)
    defer cancel()

    result, err := c.api.ContainerInspect(inspectCtx, containerID, client.ContainerInspectOptions{})
    // ...
    return result.Container, nil
}
```

Uses a singleton pattern so the whole program shares one connection:

```go
var (
    instance *Client
    once     sync.Once
    initErr  error
)

func NewClient() (*Client, error) {
    once.Do(func() {
        cli, err := client.New(client.FromEnv)
        // ...
        instance = &Client{api: cli}
    })
    // ...
    return instance, nil
}
```

`client.FromEnv` reads `DOCKER_HOST` and the TLS variables. It does not read the contexts of the `docker` command.

### dockertest

A fake Docker daemon for tests. It answers the calls docksec makes with whatever a test puts in, and it can refuse single ones:

```go
daemon.Reset()                            // A hardened daemon with nothing on it
daemon.AddContainer(ctr)                  // Listed and inspectable
daemon.AddHistory("sha256:web", "RUN x")  // docker history of an image
daemon.FailInspect("broken-id", 500)      // The daemon cannot describe it
daemon.Stop()                             // No request succeeds
```

It looks at the request like Docker does. A list of containers has only the running ones unless the request says `all`, and an ID nobody added is a 404. If docksec stopped asking for all containers, the tests would notice.

## internal/report

Each output format implements the Reporter interface:

```go
type Reporter interface {
    Report(content Content) error
}
```

`Content` has the findings, what a filter left out, and the targets that could not be scanned. Every format has to show all three, because a report without findings reads as an all-clear.

`NewReporter` picks the format. With `--output-file` it wraps the reporter in a `fileReporter`, which opens the file only when the scan is done:

```go
func (r *fileReporter) Report(content Content) error {
    file, err := os.Create(r.path)
    if err != nil {
        return fmt.Errorf("creating output file: %w", err)
    }
    return errors.Join(r.newReporter(file).Report(content), file.Close())
}
```

`os.Create` empties an existing file. If that happened at startup, a scan that fails because Docker is down would also cost you yesterday's report. The error of `Close` counts, because some file systems report a full disk only there.

### content.go

`Filter` takes findings out for an option and remembers them:

```go
content.Filter("--severity", cfg.Severity, isShown)

content.Findings  // what the option asks for
content.LeftOut   // [{By: "--severity high", Findings: ...}]
```

`SkipContainers` adds such an entry for the containers that a name pattern left out. Nobody looked at those, so the entry has their number instead of findings.

`list` is what a format calls to get the findings it should print. For a report with more than `MaxListedFindings`, it returns the worst ones and adds the rest to what is left out. Totals come from `content.Findings`, which has all of them.

### terminal.go

Output for people:

```go
func (r *TerminalReporter) Report(content Content) error {
    // ...
    leftOut := content.LeftOut
    if len(content.Findings) > 0 {
        if !r.quiet {
            var listed finding.Collection
            listed, leftOut = content.list()
            r.printHeader()
            r.printFindings(listed)
        }
        r.printSummary(content.Findings)
    }
    r.printLeftOut(leftOut)
    r.printFailures(content.Failures)

    return r.w.Flush()
}
```

`--quiet` sets `quiet`, which leaves only the summary, what the filters left out, and the failures.

`colored` comes from `usesColor` in `reporter.go`. It is true if the report goes to a terminal, unless `NO_COLOR` is set or the terminal calls itself `dumb`.

`r.w` is a `bufio.Writer`. It remembers the first write that failed and ignores everything after it, so the many small print calls don't have to check for errors. `Flush` returns that error at the end.

A service name can contain any character, also the escape sequence that clears a terminal. All text goes through `print`, which replaces characters without a visible form. Without that, a compose file could wipe the finding about itself from your screen.

### json.go

One document with a summary, the findings, a `left_out` list if there was a filter or too much to list, and an `errors` list if something was not scanned:

```json
"summary": {"total": 0, "by_severity": {}},
"findings": [],
"left_out": [
  {"by": "--exclude-container test-*", "containers": 4},
  {"by": "--severity info,low", "findings": {"total": 6, "by_severity": {"CRITICAL": 1, "MEDIUM": 5}}}
]
```

The other field names are in the `json` tags of `jsonReport` and `jsonFinding`. `testdata/report.json` is a complete example.

### sarif.go

SARIF (Static Analysis Results Interchange Format) for GitHub Security tab:

```go
type sarifReport struct {
    Schema  string     `json:"$schema"`
    Version string     `json:"version"`
    Runs    []sarifRun `json:"runs"`
}
```

A run has a list of rules and a list of results. Three details decide whether GitHub shows them correctly:

- `rules` and `results` are lists even when they are empty. The upload action rejects a file with `null` there, which would make exactly the clean scans fail.
- GitHub rates an alert by the score of its rule, not of the result. `worstByRule` finds the worst finding of each rule, and the rule gets its score.
- GitHub takes a path as relative to the root of the repository. docksec writes the path of a file relative to the working directory, so run it from that root. A file outside of the working directory keeps its absolute path. Containers, images, and the daemon have no file. They get a path under `docker/`, such as `docker/container/web`.

### junit.go

JUnit XML for CI/CD integration:

```go
type junitTestSuites struct {
    XMLName  xml.Name         `xml:"testsuites"`
    // ...
    Tests    int              `xml:"tests,attr"`
    Failures int              `xml:"failures,attr"`
    Errors   int              `xml:"errors,attr"`
    // ...
    Suites   []junitTestSuite `xml:"testsuite"`
}
```

Jenkins, GitLab CI, and others understand JUnit format for test reporting. Every finding is a test, and it fails from LOW on. A target that could not be scanned is a test with an error, and what a filter left out is a skipped test.

## Extending docksec

[03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) shows how to add a container check and a secret pattern. An output format takes four steps:

1. Create a new file in `internal/report/` (e.g., `csv.go`) and implement the Reporter interface:

```go
type CSVReporter struct {
    w io.Writer
}

func (r *CSVReporter) Report(content Content) error {
    listed, leftOut := content.list()

    w := csv.NewWriter(r.w)
    _ = w.Write([]string{"ID", "Severity", "Title", "Target"})
    for _, f := range listed {
        _ = w.Write([]string{f.ID, f.Severity.String(), f.Title, f.Target.String()})
    }
    for _, omission := range leftOut {
        _ = w.Write([]string{"", "NOTE", omission.String(), ""})
    }
    for _, failure := range content.Failures {
        _ = w.Write([]string{"", "ERROR", "Not scanned", failure.Error()})
    }
    w.Flush()
    return w.Error()
}
```

2. Add a case to `selectFormat` in `reporter.go`:

```go
case "csv":
    return func(w io.Writer) Reporter {
        return &CSVReporter{w: w}
    }, nil
```

3. Add `"csv"` to `formats` in `reporter_test.go`. The tests there then check that your format reports a full disk and leaves an existing file alone until the scan is done. Give it an entry in `TestReporters_NameEveryFilter` as well, and one in `TestReporters_WholeReport`, which compares it with a report you write down in `testdata/report.csv`

4. Name the format in the help text of `--output` in `cmd/docksec/main.go`

## Testing Strategy

`go test ./...` needs no Docker host. The tests are split by what they feed in:

**Unit tests** for the rules and parser packages use plain strings:
```go
func TestRunsDownload_DataIsNotRun(t *testing.T) {
    for _, command := range []string{
        "curl -fsSL https://example.com/a.tgz | tar xz",
        "curl -s https://example.com/sums | sha256sum -c -",
        // ...
    } {
        assert.False(t, RunsDownload(command), command)
    }
}
```

**Analyzer tests** write a small Dockerfile or compose file, run `Analyze`, and look at the findings. Container, daemon, and image tests use `internal/docker/dockertest`. The real SDK client talks to it, so decoding and error handling are covered too:
```go
var daemon dockertest.Daemon

func TestMain(m *testing.M) {
    os.Exit(daemon.RunTests(m))
}
```

**Scanner and CLI tests** run whole scans against the same fake daemon. They cover what has to work together: filters, reports, failures, and exit codes.

**Fixture tests** in `tests/` scan the good and bad files in `tests/testdata/`. The README there has a table with the number of findings per severity for every file, and `TestFixtures_MatchReadme` compares it with what the analyzers return.
