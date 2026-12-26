# Implementation Guide

This document walks through the actual code. We'll build key features step by step and explain the decisions along the way.

## File Structure Walkthrough
```
docker-security-audit/
├── cmd/docksec/
│   └── main.go              # Entry point: CLI setup, Cobra commands
├── internal/
│   ├── analyzer/
│   │   ├── analyzer.go      # Interface definition
│   │   ├── container.go     # Running container security checks
│   │   ├── daemon.go        # Docker daemon config validation
│   │   ├── image.go         # Image metadata and history inspection
│   │   ├── dockerfile.go    # Dockerfile static analysis
│   │   └── compose.go       # docker-compose.yml analysis
│   ├── benchmark/
│   │   └── controls.go      # CIS Docker Benchmark v1.6.0 controls
│   ├── config/
│   │   ├── config.go        # Configuration struct and filters
│   │   └── constants.go     # Worker counts, timeouts, thresholds
│   ├── docker/
│   │   ├── client.go        # Docker SDK wrapper with timeouts
│   │   └── dockertest/      # Fake Docker daemon for tests
│   ├── finding/
│   │   └── finding.go       # Finding model and collection methods
│   ├── parser/
│   │   ├── dockerfile.go    # BuildKit-based Dockerfile parser
│   │   ├── buildargs.go     # ARG and ENV values at every line
│   │   ├── composetree.go   # Resolves anchors and merge keys
│   │   ├── interpolate.go   # Resolves ${VARIABLE:-default} values
│   │   └── compose.go       # Reads both forms of published ports
│   ├── report/
│   │   ├── reporter.go      # Reporter factory
│   │   ├── terminal.go      # Colored terminal output
│   │   ├── json.go          # Structured JSON
│   │   ├── sarif.go         # SARIF 2.1.0 for GitHub
│   │   └── junit.go         # JUnit XML for CI/CD
│   ├── rules/
│   │   ├── capabilities.go  # 41 capabilities with risk levels
│   │   ├── downloads.go     # Shell commands that run downloads
│   │   ├── paths.go         # 200+ sensitive host paths
│   │   └── secrets.go       # 100+ secret patterns + entropy
│   └── scanner/
│       └── scanner.go       # Orchestration: concurrent execution
├── Dockerfile               # Multi-stage build
├── go.mod                   # Dependencies
└── go.sum
```

## Building Core Feature 1: Container Security Analysis

### Step 1: Detect Privileged Containers

What we're building: Check if containers run with --privileged flag.

The privileged flag gives containers all Linux capabilities and access to all devices. It's effectively root on the host.

`checkPrivileged` in `internal/analyzer/container.go`:
```go
func (a *ContainerAnalyzer) checkPrivileged(
    target finding.Target,
    info container.InspectResponse,
) finding.Collection {
    var findings finding.Collection

    if info.HostConfig.Privileged {
        control, _ := benchmark.Get("5.5")
        f := finding.New("CIS-5.5", control.Title, finding.SeverityCritical, target).
            WithDescription(control.Description).
            WithCategory(string(CategoryContainerRuntime)).
            WithRemediation(control.Remediation).
            WithReferences(control.References...).
            WithCISControl(control.ToCISControl())
        findings = append(findings, f)
    }

    return findings
}
```

**Why this code works:**
- The Docker SDK populates `HostConfig.Privileged` from the container's runtime config
- `benchmark.Get()` retrieves CIS control 5.5 with title, description, remediation
- The builder pattern constructs the finding with all metadata in one readable chain
- `append` works on the nil collection (nil slice is valid in Go)

**Common mistakes here:**
```go
// Wrong: Not checking the actual runtime state
if strings.Contains(info.Config.Image, "privileged") {
    // This checks image name, not actual --privileged flag
}

// Why this fails: Image name has nothing to do with runtime flags.
// Always check HostConfig for runtime configuration.

// Wrong: Creating finding without CIS control
f := finding.New("privileged", "Bad container", finding.SeverityCritical, target)

// Why this fails: Loses compliance mapping. Reports won't show CIS control ID.
// Always attach control metadata when implementing CIS checks.
```

### Step 2: Check Added Capabilities

Containers can add capabilities beyond Docker's defaults using --cap-add.

`checkCapabilities` in `internal/analyzer/container.go`:
```go
func (a *ContainerAnalyzer) checkCapabilities(
    target finding.Target,
    info container.InspectResponse,
) finding.Collection {
    var findings finding.Collection

    for _, cap := range info.HostConfig.CapAdd {
        capName := strings.ToUpper(string(cap))
        capInfo, exists := rules.GetCapabilityInfo(capName)
        if !exists {
            continue
        }

        if capInfo.Severity >= finding.SeverityHigh {
            control, _ := benchmark.Get("5.4")
            title := "Dangerous capability added: " + capName
            if capInfo.Severity == finding.SeverityCritical {
                title = "Critical capability added: " + capName
            }
            f := finding.New("CIS-5.4", title, capInfo.Severity, target).
                WithDescription(capInfo.Description).
                WithCategory(string(CategoryContainerRuntime)).
                WithRemediation(control.Remediation).
                WithReferences(control.References...).
                WithCISControl(control.ToCISControl())
            findings = append(findings, f)
        }
    }

    return findings
}
```

**What's happening:**
1. Iterate the `CapAdd` array from Docker inspect output
2. Normalize to uppercase (Docker uses caps or lowercase, our rules use uppercase)
3. Look up the capability in the rules database (O(1) map access)
4. Skip unknown capabilities (defensive - Docker might add new ones)
5. Only report HIGH and CRITICAL (skip LOW ones like CAP_NET_BIND_SERVICE)
6. Use the severity from the rules database, not hardcoded in the analyzer

**Why we do it this way:**
Separation of concerns. Analyzer knows how to extract CapAdd, rules package knows which capabilities are dangerous. Adding a new dangerous capability just requires updating `internal/rules/capabilities.go`, not modifying analyzer code.

`--cap-add=ALL` shows how far that goes. `ALL` is not a Linux capability, so it is easy to miss, and skipping unknown names would hide the most dangerous option of all. One `CAP_ALL` entry in the database covers it for containers and compose files alike.

**Alternative approaches:**
- Hardcode dangerous capabilities in analyzer: Works but duplicates knowledge. If we add Dockerfile checks later, we'd need same list there.
- Check all capabilities equally: Would flag CAP_NET_BIND_SERVICE (severity LOW) same as CAP_SYS_ADMIN (CRITICAL). User gets noise.

### Step 3: Validate Mount Security

Containers can bind mount host paths. Some paths enable container escape.

`checkMounts` in `internal/analyzer/container.go`:
```go
func (a *ContainerAnalyzer) checkMounts(
    target finding.Target,
    info container.InspectResponse,
) finding.Collection {
    var findings finding.Collection

    for _, point := range info.Mounts {
        if point.Type != mount.TypeBind {
            continue
        }
        source := point.Source

        if rules.IsDockerSocket(source) {
            control, _ := benchmark.Get("5.32")
            pathInfo, _ := rules.GetPathInfo(source)
            f := finding.New("CIS-5.32", "Container runtime socket mounted: "+source, finding.SeverityCritical, target).
                WithDescription(pathInfo.Description).
                WithCategory(string(CategoryContainerRuntime)).
                WithRemediation(control.Remediation).
                WithReferences(control.References...).
                WithCISControl(control.ToCISControl())
            findings = append(findings, f)
            continue
        }

        if rules.IsSensitivePath(source) {
            control, _ := benchmark.Get("5.6")
            pathInfo, _ := rules.GetPathInfo(source)
            severity := rules.GetPathSeverity(source)

            description := control.Description
            if pathInfo.Description != "" {
                description = pathInfo.Description
            }

            f := finding.New("CIS-5.6", "Sensitive host path mounted: "+source, severity, target).
                WithDescription(description).
                WithCategory(string(CategoryContainerRuntime)).
                WithRemediation(control.Remediation).
                WithReferences(control.References...).
                WithCISControl(control.ToCISControl())
            findings = append(findings, f)
        }
    }

    return findings
}
```

**Key parts explained:**

**Mount type**
```go
if point.Type != mount.TypeBind {
    continue
}
```
Only a bind mount opens a host path somebody chose. A named volume has a source as well, but that is the directory Docker manages for it under `/var/lib/docker/volumes`, and a tmpfs has none.

**Docker socket check**
```go
if rules.IsDockerSocket(source) {
    // Always CRITICAL severity
    // Docker socket gives full daemon control
}
```
This is separated from generic sensitive paths because Docker socket is special. It's not just sensitive, it's a direct escape vector. Continue statement prevents double-reporting (`IsSensitivePath` is true for a socket as well).

**Sensitive path check**
```go
severity := rules.GetPathSeverity(source)
```
Different paths have different severities. `/etc/shadow` is CRITICAL (password hashes), `/tmp` is MEDIUM (info disclosure). Rules package determines severity based on path database.

**The path in the title**
```go
"Sensitive host path mounted: " + source
```
A container can have five mounts, and all of them are checked by the same rule. The title is what makes them five findings with five IDs, so it has to say which mount it is about.

**Path-specific descriptions**
```go
description := control.Description
if pathInfo.Description != "" {
    description = pathInfo.Description
}
```
CIS control 5.6 is generic ("Don't mount sensitive paths"). PathInfo has specific descriptions like "Docker daemon socket. Full control over Docker, container escape possible." More actionable for users.

## Building Core Feature 2: Dockerfile Static Analysis

### The Problem

Dockerfiles can hardcode secrets, run as root, download untrusted code. We need to catch these before images get built.

### The Solution

Parse Dockerfile into AST using BuildKit parser (same parser Docker uses), then run security checks on each instruction.

### Implementation

`Analyze` in `internal/analyzer/dockerfile.go`:
```go
func (a *DockerfileAnalyzer) Analyze(
    ctx context.Context,
) (finding.Collection, error) {
    ast, err := parser.ParseDockerfile(a.path)
    if err != nil {
        return nil, err
    }
    if len(ast.Stages) == 0 {
        return nil, errNoStages
    }

    target := finding.Target{
        Type: finding.TargetDockerfile,
        Name: a.path,
    }

    var findings finding.Collection

    findings = append(findings, a.checkUserInstruction(target, ast)...)
    findings = append(findings, a.checkHealthcheck(target, ast)...)
    findings = append(findings, a.checkAddInstruction(target, ast)...)
    findings = append(findings, a.checkSecrets(target, ast)...)
    findings = append(findings, a.checkLatestTag(target, ast)...)
    findings = append(findings, a.checkCurlPipe(target, ast)...)
    findings = append(findings, a.checkSudo(target, ast)...)

    return findings, nil
}
```

BuildKit parser gives us an AST (abstract syntax tree) with one node per instruction. `internal/parser/dockerfile.go` turns it into `Commands`, each with its arguments and line numbers, and `Stages`, one per `FROM`.

`docker build -f` takes a file of any name, so docksec does too. `newFileAnalyzer` in `internal/scanner/scanner.go` reads a file as a compose file if its name ends in `.yml`, `.yaml`, or `.json`, and as a Dockerfile otherwise.

A file without a single `FROM` is therefore an error, not a clean result. The parser accepts almost any text as instructions, so a README passed by mistake has to be caught here.

**Checking for USER instruction** (`checkUserInstruction`):
```go
func (a *DockerfileAnalyzer) checkUserInstruction(
    target finding.Target,
    ast *parser.DockerfileAST,
) finding.Collection {
    var findings finding.Collection
    control, _ := benchmark.Get("4.1")
    effective := ast.EffectiveCommands("USER")

    for _, cmd := range ast.GetInstructions("USER") {
        if len(cmd.Arguments) == 0 || !isRootUser(cmd.Arguments[0]) {
            continue
        }
        loc := &finding.Location{Path: a.path, Line: cmd.StartLine}

        if isOneOf(effective, cmd) {
            f := finding.New("CIS-4.1", "Final image runs as root", finding.SeverityMedium, target).
                WithDescription("The USER that applies to the final image is root, or a variable without a value, which has the same effect.").
                WithCategory(string(CategoryDockerfile)).
                WithLocation(loc).
                WithRemediation(control.Remediation).
                WithReferences(control.References...).
                WithCISControl(control.ToCISControl())
            findings = append(findings, f)
            continue
        }

        f := finding.New("DS-USER-ROOT", "USER instruction sets root user", finding.SeverityMedium, target).
            WithDescription("Dockerfile explicitly sets USER to root, which should be avoided.").
            WithCategory(string(CategoryDockerfile)).
            WithLocation(loc).
            WithRemediation("Create and use a non-root user in the Dockerfile.")
        findings = append(findings, f)
    }

    if slices.Contains(effective, nil) {
        loc := &finding.Location{
            Path: a.path,
            Line: ast.FinalStage().StartLine,
        }
        f := finding.New("CIS-4.1", control.Title, finding.SeverityMedium, target).
            WithDescription(control.Description).
            WithCategory(string(CategoryDockerfile)).
            WithLocation(loc).
            WithRemediation(control.Remediation).
            WithReferences(control.References...).
            WithCISControl(control.ToCISControl())
        findings = append(findings, f)
    }

    return findings
}
```

**Why this approach:**
- Detects explicit USER root in every spelling: `root`, `0`, `root:root`, `0:0` (people do this to "fix" permission errors)
- Separates the user of the final image from one that a later USER replaces. Only the first breaks CIS control 4.1, so only that finding carries the control and shows up with `--cis 4.1`
- Reports missing USER with line number pointing to last FROM
- Location with line number lets GitHub display inline warnings
- Handles multi-stage builds correctly, as explained next

**Which instruction counts in a multi-stage build:**

Only the last stage becomes the image, but it inherits from the stage it is built on:

```dockerfile
FROM node:22-alpine AS base
USER node

FROM golang:1.26 AS tools
RUN go install example.com/tool@v1.4.0

FROM base
COPY --from=tools /go/bin/tool /usr/local/bin/
```

This image runs as `node`. `tools` has no USER, but nothing inherits from it, and `COPY --from` copies files, not settings. `EffectiveCommands` in `internal/parser/dockerfile.go` walks that chain:

```go
for i := range slices.Backward(d.Stages) {
    if i < len(d.Stages)-1 && !isInherited[i] {
        continue
    }

    stage := &d.Stages[i]
    cmd := stage.last(instruction)
    if cmd != nil || len(stage.Parents) == 0 || /* ... */ {
        effective = append(effective, cmd)
        continue
    }
    for _, parent := range stage.Parents {
        isInherited[parent] = true
    }
}
```

It starts at the last stage, takes the last matching instruction there, and otherwise moves on to the parent. `checkHealthcheck` uses it too, because HEALTHCHECK is inherited the same way.

A stage can have more than one parent:

```dockerfile
FROM alpine:3.22 AS base-amd64
USER app

FROM alpine:3.22 AS base-arm64

FROM base-${TARGETARCH}
```

`docker build --platform` decides which stage the last line means. The image for amd64 runs as `app`, the one for arm64 as root. `EffectiveCommands` returns one result for each, and `nil` stands for the image that has no USER.

**What a variable is worth** (`internal/parser/buildargs.go`):

`USER ${APP_USER}` is as good as the value of `APP_USER`. Where that value comes from depends on the line that sets it:

| `APP_USER` is set by | User of the image |
|----------------------|-------------------|
| `ARG APP_USER=root` in the same stage | root |
| `ARG APP_USER=app` above the first `FROM`, and nowhere else | root, because the stage does not see it |
| `ARG APP_USER` without a default | root, unless the build command passes a value |
| nothing in this file | unknown, because the base image can set it |

docksec reports the first three. The second is an easy mistake to make: `USER` gets an empty name, and Docker runs the container as root without a warning. In the third case, give the argument a default, or write `${APP_USER:?}`, which stops the build when the value is missing.

`checkLatestTag` relies on the same model. `FROM base` names a stage and `FROM scratch` is an empty image, so neither can have a tag. For everything else it reads the base image with the defaults of build arguments filled in: `ARG BASE=node:latest` followed by `FROM ${BASE}` is reported.

**When ADD is right** (`checkAddInstruction`):

The benchmark recommends COPY, because ADD does more than its name says. But there are two things COPY cannot do, so neither of these is reported:

```dockerfile
ADD rootfs.tar.xz /
ADD --checksum=sha256:<digest> https://example.com/app.tar.gz /src/
```

The first unpacks an archive. The second stops the build if the download is not the file you expected. What remains is an ADD that only copies (CIS-4.9, LOW) and one that accepts whatever a URL returns (DS-ADD-URL, MEDIUM).

**Secret detection with entropy** (`checkSecrets`):
```go
for _, cmd := range ast.Commands {
    for _, variable := range cmd.Variables() {
        isRequested := cmd.Instruction == "ARG" && variable.Value == ""
        if rules.IsSensitiveEnvName(variable.Name) &&
            (isRequested || rules.MayBeSecret(variable.Value)) {
            // CIS-4.10, HIGH
        }

        if rules.IsHighEntropyString(
            variable.Value,
            config.MinSecretLength,
            config.MinEntropyForSecret,
        ) {
            // DS-HIGH-ENTROPY, MEDIUM
        }
    }

    for _, secret := range rules.DetectSecrets(literalText(cmd)) {
        // CIS-4.10, HIGH, names the type of secret
    }
}
```

`Variables` returns every pair an ENV or ARG line sets. One line can set several, as in `ENV NODE_ENV=production DB_PASSWORD=hunter2`, and the secret can be any of them.

`isRequested` is about `ARG DB_PASSWORD`. There is no secret in the file yet, but the line asks for one in the build command, and from there it gets into the history of the image. `ENV DB_PASSWORD=` has no value either, and it asks for nothing.

`literalText` returns what the instruction runs or writes into the image. A heredoc keeps its body apart from the instruction, so it has to be added:

```dockerfile
RUN <<EOF
export AWS_SECRET_ACCESS_KEY=...
EOF
```

Without the body, all there is to search is `RUN <<EOF`.

Three-layer secret detection:

1. **Sensitive variable names**: ENV API_KEY, ARG PASSWORD → Flag unless the value is a switch like `true`, a file name, or an address without a password
2. **High entropy**: Random-looking strings like `aB3xK9mP2qL5nR8t` → Likely secrets
3. **Pattern matching**: 100+ regex patterns for AWS keys, GitHub tokens, etc.

Entropy calculation, `CalculateEntropy` in `internal/rules/secrets.go`:
```go
func CalculateEntropy(s string) float64 {
    if len(s) == 0 {
        return 0
    }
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

"password" has 2.75 bits per character, "Tr0ub4dor&3" has 3.28, and a random key of 40 letters and digits about 4.8. The threshold is 4.5.

Entropy alone cannot tell a key from ordinary text with many different characters. AWS's example key `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` has 4.66 bits/char, and `-XX:MaxRAMPercentage=75 -Dfile.encoding=UTF-8 -Xlog:gc` has 4.68. `IsHighEntropyString` therefore looks only at values made of the characters tokens use: letters, digits, and `+ / = _ . ~ -`.

It also misses short tokens. A string of 16 characters has at most 4.0 bits per character, which is what it gets when no character repeats. Lowering the threshold would not help, because a name like `ProjectX-Backend1` has 3.85. What makes a token look random is not only which characters it has, but in which order:

```go
func IsHighEntropyString(s string, minLength int, minEntropy float64) bool {
    if len(s) < minLength || !tokenShape.MatchString(s) {
        return false
    }
    return CalculateEntropy(s) >= minEntropy || keepsChangingKind(s)
}
```

`keepsChangingKind` replaces every lower case letter with `a`, every upper case letter with `A`, and every digit with `0`. Then it counts how often the kind changes from one character to the next:

| Value | As kinds | Changes | Result |
|-------|----------|---------|--------|
| `aB3xK9mP2qL5nR8t` | `aA0aA0aA0aA0aA0a` | 15 of 15 | random |
| `MyApplication2024` | `AaAaaaaaaaaaa0000` | 4 of 16 | ordinary |
| `Ubuntu-24.04-LTS` | `Aaaaaa-00.00-AAA` | 1 of 15 | ordinary |

In a random token, about six in ten pairs of neighboring characters differ in kind. The limit is 45% (`minKindChangeShare`), and all three kinds have to be there. The second rule keeps checksums out: `d41d8cd98f00b204e9800998ecf8427e` has no upper case letter. A hex key has none either, so only its pattern or the name of its variable can give it away.

**Downloads that run unchecked** (`checkCurlPipe`):

`curl ... | sh` gives a remote server root in the build, with no chance to verify anything. `RunsDownload` in `internal/rules/downloads.go` recognizes the common forms, whatever options and commands are in between:

```bash
curl -fsSL https://example.com/install.sh | sh
wget -qO- https://example.com/install.sh | sudo -E bash -
{ curl -fsSL https://example.com/install.sh; } | timeout 60 bash
bash -c "$(curl -fsSL https://example.com/install.sh)"
bash <(curl -s https://example.com/install.sh)
```

The hard part is what must not match:

```bash
curl -fsSL https://example.com/app.tgz | tar xz
curl -s https://example.com/data.json | python3 -m json.tool
curl -s https://example.com/names.txt | bash - count.sh
curl -fsSL https://example.com/app.sh -o app.sh && sh ./app.sh
```

In the first three the download is data. In the last one it is a file, so there is a place to put a checksum. An interpreter counts only when it reads its program from the pipe.

Looking at a command does not always tell you which list it belongs to. The third one looks like a pipe into `bash -`, but bash takes `count.sh` as its program. Before you change the patterns, put a script named `curl` that prints `echo RAN` into your `PATH` and see what happens.

## Building Core Feature 3: Compose File Analysis

### The Problem

A compose file is YAML, but reading it as plain YAML misses settings. This service is privileged and mounts the Docker socket:

```yaml
x-agent: &agent
  privileged: ${AGENT_PRIVILEGED:-yes}
  volumes:
    - /var/run/docker.sock:/var/run/docker.sock

services:
  monitor:
    <<: *agent
    image: monitor:2.1
```

Under `services` there is no `privileged` key and no `volumes` key, only a merge key named `<<`. And the value is not `true`, it is a variable with a default.

### The Solution

Resolve everything first, then run simple checks. `ParseComposeTree` in `internal/parser/composetree.go` returns a tree in which aliases are followed, merge keys are expanded, and variables are replaced. The analyzer can then ask for a key:

```go
privNode := findNode(node, "privileged")
if parser.IsTrue(privNode) {
    loc := &finding.Location{Path: a.path, Line: privNode.Line}
    // CIS-5.5, CRITICAL
}
```

Three rules decide what the tree contains:

- **A key in the service wins over a merged one**, and with several sources the first one wins. This is how YAML defines merge keys.
- **A variable with a default becomes the default.** That is what Compose uses when the variable is not set, so it is what most people run.
- **A variable without a default stays `${NAME}`.** Its value is not in the file, so nothing can be said about it.

The third rule is also what tells a secret from a reference to one. `LiteralParts` in `internal/parser/interpolate.go` returns the text around the unknown variables:

| Value | In the file | Finding |
|-------|-------------|---------|
| `DB_PASSWORD: hunter2` | `hunter2` | yes |
| `DB_PASSWORD: ${DB_PASSWORD:-hunter2}` | `hunter2` | yes |
| `DB_PASSWORD: ${DB_PASSWORD}` | nothing | no |
| `DATABASE_URL: postgres://app:${DB_PASSWORD}@db/app` | a URL without its password | no |

A file without any services is an error, for the same reason as a Dockerfile without FROM. It is usually the wrong file, and "no issues" would be the wrong answer.

A file with more than one YAML document is an error too. Compose merges the documents, and `privileged: true` in the second one changes a service in the first. docksec does not repeat that merge. The error message names the command that does it, `docker compose config --no-interpolate`, and you scan what it prints.

A compose file can also bring in other files: `include` adds their services, and `extends: {file: ...}` takes over the settings of one. docksec does not open those files. It checks the services it can see and returns an error for every file it has not read, so the scan ends with exit code 2 even without a finding. The merged file from the command above has everything in it.

`extends` without a `file` is no gap, because docksec checks both services. It checks each of them the way it is written, though, so a limit that a service only inherits is reported as missing. In the merged file it is there.

**Limits that limit nothing** (`setsLimit`):

The value of a key matters as much as the key. Docker reads `mem_limit: 0` and `pids_limit: -1` as "no limit", so a service with both of them gets the same findings as a service with neither.

## Security Implementation

### Capability Risk Assessment

File: `internal/rules/capabilities.go`
```go
var Capabilities = map[string]CapabilityInfo{
    "CAP_SYS_ADMIN": {
        Severity:    finding.SeverityCritical,
        Description: "Perform a range of system administration operations. Effectively root - mount filesystems, quotas, namespaces, etc.",
    },
    "CAP_SYS_PTRACE": {
        Severity:    finding.SeverityCritical,
        Description: "Trace arbitrary processes using ptrace. Read/write memory of any process, inject code, steal secrets.",
    },
    "CAP_NET_ADMIN": {
        Severity:    finding.SeverityHigh,
        Description: "Perform network administration operations. Modify routing, firewall rules, sniff traffic, MITM attacks.",
    },
    // ... 38 more capabilities, and CAP_ALL
}

func GetCapabilityInfo(cap string) (CapabilityInfo, bool) {
    info, ok := Capabilities[normalizeCapability(cap)]
    return info, ok
}

func normalizeCapability(cap string) string {
    normalized := strings.ToUpper(strings.TrimSpace(cap))
    if !strings.HasPrefix(normalized, "CAP_") {
        normalized = "CAP_" + normalized
    }
    return normalized
}
```

**What this prevents:**
A capability that passes because of its spelling. Docker accepts `SYS_ADMIN`, `CAP_SYS_ADMIN`, and `sys_admin`, and they all mean the same. The map has one key for each capability, and every name is brought into that form before the lookup.

**What happens if you remove this:**
The analyzers skip a capability they don't know, because Linux gets new ones from time to time. Without `normalizeCapability`, `cap_add: [sys_admin]` would be one of the unknown ones, and the most dangerous capability there is would not be reported.

### Path-Based Attack Prevention

File: `internal/rules/paths.go` (yes, over 1000 lines)
```go
var DockerSocketPaths = map[string]PathInfo{
    "/run/docker.sock": {
        Severity:    finding.SeverityCritical,
        Description: "Docker daemon socket. Full control over Docker, container escape possible.",
    },
    "/run/user/1000/docker.sock": {
        Severity:    finding.SeverityCritical,
        Description: "Rootless Docker socket. Full control over the containers and files of the user that runs it.",
    },
    // ... containerd, CRI-O, podman sockets
}

var SensitiveHostPaths = map[string]PathInfo{
    "/etc/shadow": {
        Severity:    finding.SeverityCritical,
        Description: "Password hashes. Direct credential access.",
    },
    "/var/lib/kubelet/pods": {
        Severity:    finding.SeverityCritical,
        Description: "Kubelet pod data. Access to all pod volumes and secrets.",
    },
    "/root/.aws": {
        Severity:    finding.SeverityCritical,
        Description: "AWS credentials and configuration.",
    },
    // ... 200+ paths
}
```

One directory can have many names, so every path is normalized before the lookup:
```go
func normalizePath(raw string) string {
    normalized := path.Clean(strings.TrimSpace(raw))
    normalized = varRun.ReplaceAllString(normalized, "/run$1")
    return userRunDir.ReplaceAllString(normalized, anyUserRunDir)
}
```

`path.Clean` takes care of `/etc/` and `/srv/../etc`. `/var/run` becomes `/run`, because the first is a symlink to the second. And every user has a directory under `/run/user`, so `/run/user/1001` becomes the one in the map.

Then `GetPathInfo` searches in both directions:
```go
func GetPathInfo(raw string) (PathInfo, bool) {
    normalized := normalizePath(raw)
    info, isListed := nearestEntry(normalized)

    exposesRuntime := isBeneath(dockerDataRoot, normalized) ||
        containsAny(normalized, maps.Keys(DockerSocketPaths))
    if exposesRuntime && info.Severity < finding.SeverityCritical {
        return exposedRuntime, true
    }
    if isListed {
        return info, true
    }
    return PathInfo{Severity: finding.SeverityLow},
        containsAny(normalized, maps.Keys(listedPaths))
}
```

**Upwards:** `nearestEntry` checks the path itself, then its parent, and so on. Mounting `/etc/kubernetes/pki/ca.crt` should flag because `/etc/kubernetes/pki` is sensitive. Exact match only would miss this.

The closest entry has to win. `/etc/docker/daemon.json` is below `/etc/docker` (HIGH) and below `/etc` (CRITICAL). A loop over the map that takes the first prefix it finds would return sometimes one and sometimes the other, because Go iterates over a map in random order. The severity of a finding would then change from run to run, and `--fail-on` with it.

**Downwards:** a mount includes everything inside the directory. The entry for `/run` is only MEDIUM, but the Docker socket is in there, so the result is CRITICAL. A directory like `/opt` that merely contains other entries is LOW, because most hosts do not have most of these paths.

## Data Flow Example

Let's trace a complete scan through the system.

**Scenario:** User runs `docksec scan --target containers --severity high`

### Request Comes In
```go
// Entry point: newScanCmd and runScan in cmd/docksec/main.go
cfg := &config.Config{
    Targets:  []string{"containers"},
    Severity: []string{"high"},
    Output:   "terminal",
    Workers:  20,
}
scanner, _ := scanner.New(cfg)
```

At this point:
- Targets, severities, and container name patterns validated
- Docker client created, because the `containers` target needs one
- Analyzers built: [ContainerAnalyzer]
- Terminal reporter instantiated with colored output

### Processing Layer
```go
// Processing: Run in internal/scanner/scanner.go
results := s.runAnalyzers(ctx, s.analyzers)
findings, failures := mergeResults(results)
```

This code:
- Spawns goroutine for ContainerAnalyzer
- ContainerAnalyzer calls Docker API ListContainers, which includes stopped containers
- Calls InspectContainer for one container after the other
- Runs all checks on each result: privileged, capabilities, mounts, etc.
- Findings from all checks merged into single collection
- Inspections that failed collected in `failures`

Why errgroup instead of waitgroup: `SetLimit` caps how many analyzers run at once, which a WaitGroup cannot do. Failures do not travel through the group. If the Docker daemon becomes unreachable mid-scan, every pending call fails, and each failure is in the report.

If the user presses Ctrl-C, `ctx` is canceled and every pending API call returns at once. `Run` then reports that the scan was interrupted and writes no report, because a partial one would look complete.

### Storage/Output
```go
// Run in internal/scanner/scanner.go
findings = s.filterByControl(findings)
// Without --cis this keeps everything

err := s.reporter.Report(s.filterBySeverity(findings), failures)
// The report has the HIGH findings only

if err := s.checkFailThreshold(findings); err != nil {
    // With --fail-on, this check still sees the CRITICAL ones
}
```

`filterBySeverity` returns a new collection and leaves `findings` alone. That is what keeps the `--fail-on` check independent of the report.

The result is terminal output with ANSI colors. We write to stdout directly because outputFile == "". Each finding gets formatted with severity color, title, target, location, description, remediation.

## Error Handling Patterns

### Docker API Errors

When Docker daemon is down or unreachable, we need graceful failure.
```go
// internal/docker/client.go
func (c *Client) Ping(ctx context.Context) error {
    pingCtx, cancel := context.WithTimeout(ctx, config.ConnectionTimeout)
    defer cancel()

    _, err := c.api.Ping(pingCtx, client.PingOptions{})
    if err != nil {
        return fmt.Errorf("pinging docker daemon: %w", err)
    }
    return nil
}
```

**Why this specific handling:**
5-second timeout prevents hanging when Docker socket exists but daemon is stuck. Error wrapping with %w preserves original error for debugging while adding context.

**What NOT to do:**
```go
// Bad: Silent failure
func (c *Client) Ping(ctx context.Context) error {
    _, err := c.api.Ping(ctx, client.PingOptions{})
    if err != nil {
        log.Println("ping failed")
        return nil  // Pretend success
    }
    return nil
}

// Why this is terrible: Scanner proceeds with broken client.
// Later ListContainers fails with cryptic "client not initialized" error.
// User has no idea Docker daemon is down.
```

Always fail fast with descriptive errors at boundaries.

### File Parsing Errors

Dockerfiles can be malformed. Don't crash the entire scan.
```go
// Analyze in internal/analyzer/dockerfile.go
ast, err := parser.ParseDockerfile(a.path)
if err != nil {
    return nil, err
}
```

We propagate parsing errors up to scanner. Scanner logs a warning, keeps the error in the result, and continues with other analyzers:
```go
// runAnalyzer in internal/scanner/scanner.go
result.Findings, result.Error = a.Analyze(ctx)
if result.Error != nil {
    s.logger.Warn(
        "analyzer failed",
        "name", a.Name(),
        "error", result.Error,
    )
}
return result
```

One bad Dockerfile doesn't stop container scans. It doesn't get lost either. The end of the report names it, and the exit code is 2:
```
$ docksec scan --target containers --file docker/Dockerfile
...
Not scanned: dockerfile:docker/Dockerfile: open docker/Dockerfile: no such file or directory
Error: scan incomplete: some targets could not be scanned
```

Without that, a typo in a CI job would turn the security gate off, and the job would stay green.

## Where the Time Goes

A scan does two kinds of work. The checks compare strings in memory. Asking the Docker daemon means sending a request and waiting for the answer. Measured on a desktop computer:

| Scan | Time |
|------|------|
| 500 Dockerfiles | 0.3 s |
| 1,000 containers, daemon on the same machine | less than 1 s |
| 1,000 containers, daemon 25 ms away | 26 s |

The last line is waiting and hardly anything else: 1,000 inspections, one after the other, at 25 ms each. `--workers 50` does not change it, because a worker runs an analyzer, and all containers belong to one.

So the checks are not worth optimizing, and neither is a scan of the local daemon. What would help with a remote daemon is to send several inspect requests at once. [Challenge 4.1](./04-CHALLENGES.md) does that, and it also shows what you have to take care of: the findings must keep their order, and an error of one container must not lose the others.

Measure before you change anything, with the daemon you want to scan:

```bash
time docksec scan --target containers --quiet
```

## Configuration Management

### Loading Config
```go
// cmd/docksec/main.go
func newScanCmd(cfg *config.Config) *cobra.Command {
    cmd := &cobra.Command{
        Use:   "scan",
        Short: "Scan Docker environment for security issues",
        // ...
        RunE: func(cmd *cobra.Command, args []string) error {
            return runScan(cmd.Context(), cfg)
        },
    }

    flags := cmd.Flags()

    flags.StringSliceVarP(&cfg.Targets, "target", "t", nil,
        "Scan targets: all, containers, daemon, images (default all, or none with --file)")

    flags.StringSliceVarP(&cfg.Files, "file", "f", nil,
        "Dockerfile or docker-compose.yml files to scan")

    flags.StringVarP(&cfg.Output, "output", "o", "terminal",
        "Output format: terminal, json, sarif, junit")

    // ... more flags

    return cmd
}
```

**Why this approach:**
Cobra handles flag parsing, validation, and help text generation. StringSliceVarP means `--target containers,daemon` or `--target containers --target daemon` both work.

The default of `--target` is empty, not `all`. With `all` in there, `docksec scan --file Dockerfile` and `docksec scan --target all --file Dockerfile` would look the same to the code. The first has to work on a CI runner without Docker. The second must fail there, because it cannot scan what was asked for. `includesTarget` in `internal/config/config.go` turns an empty list into the right targets.

**Validation:**
```go
// New in internal/scanner/scanner.go
if err := cfg.Validate(); err != nil {
    return nil, err
}

// ...

analyzers := buildAnalyzers(cfg, client)
if err := requireChecks(cfg.CISControls, analyzers); err != nil {
    return nil, err
}
```

We validate early because invalid config should fail at startup, not after scanning 500 containers. `Validate` checks targets, severities, and the patterns of `--include-container` and `--exclude-container`. All of them would fail quietly otherwise. `--fail-on critcal` would never fail a build. A malformed pattern such as `test-[` matches nothing, so `--exclude-container` would exclude nothing. And `--file Dockerfile --include-container web` would scan the Dockerfile only, because `--file` without `--target` leaves the host out.

An empty value needs its own check. In a script, `--file "$COMPOSE_FILE"` passes an empty string when the variable is not set. pflag, which Cobra uses to read flags, then adds nothing to the list. `--file "$COMPOSE_FILE" --file Dockerfile` would scan the Dockerfile and look like a complete scan. By the time the config is there, nobody can tell. So `newScanCmd` puts a check in front of every text flag:

```go
// cmd/docksec/main.go
type requiredValue struct {
    pflag.Value
}

func (v requiredValue) Set(text string) error {
    if text == "" {
        return errNoValue
    }
    return v.Value.Set(text)
}
```

pflag calls `Set` once for every time a flag is on the command line. The embedded `pflag.Value` brings the other methods along, so the wrapper only contains what is different.

Cobra ignores leftover words on a subcommand unless you tell it not to. `docksec scan compose.yml` would run a scan that never opens the file, so the command has an `Args` function that rejects every argument and points to `--file`.

## Testing Strategy

### Unit Tests

Example test for path matching:
```go
// internal/rules/paths_test.go
func TestIsSensitivePath(t *testing.T) {
    for _, path := range []string{
        "/", "/etc", "/etc/", "/etc/ssl/private", "/var/run/docker.sock",
    } {
        assert.True(t, IsSensitivePath(path), path)
    }
}

func TestIsSensitivePath_OtherPaths(t *testing.T) {
    for _, path := range []string{"", " ", "/srv/app", "/etcetera"} {
        assert.False(t, IsSensitivePath(path), "%q", path)
    }
}
```

**What this tests:**
- Exact matches work, with and without a trailing slash
- Paths below a sensitive directory match
- `/etcetera` does not match just because it starts with `/etc`
- No path at all is not the root directory

**Why these specific assertions:**
A rule that says yes to everything passes the first test. The second one is what catches it, so write both when you add a rule.

### Analyzer and Scanner Tests

Container, daemon, and image checks need a Docker daemon. `internal/docker/dockertest` is a fake one. It answers the few API calls docksec makes, and the real SDK client talks to it over a loopback port:
```go
// internal/scanner/scanner_test.go
var daemon dockertest.Daemon

func TestMain(m *testing.M) {
    os.Exit(daemon.RunTests(m))
}

func TestRun_FailureKeepsOtherFindings(t *testing.T) {
    daemon.Reset()
    addPrivilegedContainer("broken")
    addPrivilegedContainer("web")
    daemon.FailInspect("broken-id", http.StatusInternalServerError)

    report, err := scan(t, func(cfg *config.Config) {
        // ...
    })

    assert.Error(t, err)
    assert.Contains(t, report, "broken-id")
    // ...
}
```

The fake sits below the SDK, so these tests also cover decoding what Docker sends. And a test can make a single call fail, which a real daemon would not do on request.

Run everything with `go test ./...`. No test needs a Docker host.

## Common Implementation Pitfalls

### Pitfall 1: Ignoring Context Cancellation

**Symptom:**
Scanner hangs when user hits Ctrl-C

**Cause:**
```go
// Bad: Ignores context
func (a *ContainerAnalyzer) Analyze(ctx context.Context) (finding.Collection, error) {
    containers, _ := a.client.ListContainers(context.Background(), true)
    // Uses context.Background() instead of ctx parameter
}
```

**Fix:**
```go
// Good: Respects context
func (a *ContainerAnalyzer) Analyze(ctx context.Context) (finding.Collection, error) {
    containers, _ := a.client.ListContainers(ctx, true)
    // Passes ctx through - if canceled, API call returns immediately
}
```

**Why this matters:**
User hits Ctrl-C → main sets up signal handler → context canceled → all API calls abort → clean shutdown in <100ms instead of waiting for all inspects to complete.

### Pitfall 2: Losing Errors in Goroutines

**Symptom:**
Goroutines fail but scan reports success

**Cause:**
```go
// Bad: Loses errors
g.Go(func() error {
    findings, err := a.Analyze(ctx)
    if err != nil {
        s.logger.Warn("analyzer failed", "error", err)
        return nil  // Only the log knows
    }
    results <- findings
    return nil
})
```

**Fix:**
```go
// Good: Keeps the error next to the findings
g.Go(func() error {
    results[i] = s.runAnalyzer(ctx, a)  // Result{Findings, Error}
    return nil
})
```

**Why this matters:**
If Docker daemon crashes mid-scan, we detect it and report failure instead of returning partial results as if scan succeeded. Returning the error from the goroutine is not enough either: `g.Wait()` keeps only the first one, and the findings of the analyzers that did work would be thrown away.

### Pitfall 3: String Comparison for Booleans

**Symptom:**
docker-compose.yml with `privileged: on` doesn't get flagged

**Cause:**
```go
// Bad: Assumes specific format
if privilegedNode.Value == "true" {
    // A yaml.Node holds the text as written: "True", "yes", "on"
}
```

**Fix:**
```go
// Good: Handles every spelling Compose accepts
if parser.IsTrue(privilegedNode) {
    // ...
}
```

Compose accepts `true`, `yes`, `y`, and `on` for booleans, in any case. `IsTrue` in `internal/parser/composetree.go` is the only place that knows the list. Two checks with their own lists would sooner or later disagree.

## Debugging Tips

### No Findings When Expecting Some

**Problem:** Running `docksec scan` on container with --privileged shows zero findings

**How to debug:**
1. Check which analyzers run: `docksec scan --verbose`
   - There is one `running analyzer` line for each. Without `name=container`, the containers were not part of the scan
2. Scan without filters: `docksec scan --target containers`
   - `--severity high` shows HIGH findings only, and a privileged container is CRITICAL
3. Look at what Docker reports: `docker inspect --format '{{.HostConfig.Privileged}}' web`
   - docksec reads the same field

**Common causes:**
- docksec talks to another daemon than `docker` does. `docker context show` prints the context that `docker` uses, and docksec reads only `DOCKER_HOST`
- The container is left out by `--include-container` or `--exclude-container`
- `--file` without `--target` scans only the files

A stopped container is not a reason. docksec scans everything `docker ps -a` lists.

## Code Organization Principles

### Why analyzer/ is Structured This Way
```
analyzer/
├── analyzer.go      # Interface definition and shared checks
├── container.go     # One file per target type
├── daemon.go
├── image.go
├── dockerfile.go
└── compose.go
```

We separate container from image from daemon because:
- Each analyzer talks to different Docker APIs (ContainerList vs ImageList vs Info)
- Each has different check logic (container mounts vs image USER instruction)
- Testing is easier when each analyzer is isolated

This makes finding specific code easy. Looking for container checks? Open container.go. Looking for Dockerfile checks? Open dockerfile.go.

### Naming Conventions

- `check*` functions return findings: `checkPrivileged()`, `checkCapabilities()`
- `analyze*` functions orchestrate checks: `analyzeContainer()`, `analyzeService()`
- `*Analyzer` structs implement Analyzer interface: `ContainerAnalyzer`, `DaemonAnalyzer`
- `*Reporter` structs implement Reporter interface: `TerminalReporter`, `JSONReporter`

Following these patterns makes it easier to scan code. See function named `checkMounts()`? You know it checks mounts and returns findings.

## Extending the Code

### Adding a New Container Check

A daemon can be configured to remap users, so that root in a container is an ordinary user on the host. `docker run --userns=host` turns that off for one container. The benchmark covers it with control 5.31, and docksec does not check it yet.

1. **Add check method** in `internal/analyzer/container.go`
```go
func (a *ContainerAnalyzer) checkUserNamespace(
    target finding.Target,
    info container.InspectResponse,
) finding.Collection {
    if info.HostConfig.UsernsMode != "host" {
        return nil
    }

    control, _ := benchmark.Get("5.31")
    f := finding.New("CIS-5.31", control.Title, finding.SeverityHigh, target).
        WithDescription(control.Description).
        WithCategory(string(CategoryContainerRuntime)).
        WithRemediation(control.Remediation).
        WithReferences(control.References...).
        WithCISControl(control.ToCISControl())
    return finding.Collection{f}
}
```

2. **Call it** from `analyzeContainer`
```go
findings = append(findings, a.checkUserNamespace(target, info)...)
```

3. **List the control** in `Controls`, so that `--cis 5.31` finds it
```go
return []string{
    // ...
    "5.16", "5.17", "5.21", "5.22", "5.26", "5.29", "5.31", "5.32",
}
```

4. **Give the tests a container that has the problem.** `go test ./internal/analyzer/` now fails with `nothing here violates 5.31`. `TestAnalyzers_SeverityMatchesControl` compares the severity of every listed control with the one in the registry, so it needs one finding of each. Add the setting to the container it changes for that purpose:
```go
sharesHost.HostConfig.UTSMode = "host"
sharesHost.HostConfig.UsernsMode = "host"
```

Done. `docksec scan --cis 5.31` lists the containers that opted out.

The control itself was already there, because `internal/benchmark/controls.go` has all 117. For a problem that the benchmark does not cover, use a rule ID that starts with `DS-`, such as `DS-COMPOSE-BIND`, and leave out `WithCISControl` and steps 3 and 4.

### Adding a New Secret Pattern

In `internal/rules/secrets.go`, append to SecretPatterns slice:
```go
{
    Type:        SecretTypeAPIKey,
    Pattern:     regexp.MustCompile(`myservice_[A-Za-z0-9]{32}`),
    Description: "MyService API Key",
},
```

The Dockerfile, compose, and image analyzers automatically use all patterns. No other changes needed.

`TestDetectSecrets_RoutineText` runs every pattern over checksums, UUIDs, and commands that look like they contain a password. If your token has no prefix of its own and the new pattern matches there, tie it to the name of the variable that holds the token. The PayPal and Postmark patterns do that.

## Next Steps

You've seen how the code works. Now:

1. **Try the challenges** - [04-CHALLENGES.md](./04-CHALLENGES.md) has specific extension ideas
2. **Add a check** - Implement the user namespace check above to verify you understand analyzer pattern
3. **Run with --verbose** - See which analyzers a scan runs with the flags you give it
