# How the Scanner Works

This document explains the architecture of docksec. Not how to use it, but how it is built and why certain decisions were made.

## The Big Picture

The scanner follows a simple pipeline:

```
Config → Docker Client → Analyzers → Findings → Filter → Reporter
```

1. Parse CLI flags into a Config struct
2. Create a single Docker client connection, unless only files are scanned
3. Build a list of analyzers based on what targets were requested
4. Run all analyzers concurrently with a worker pool
5. Collect findings and failures from all analyzers
6. Keep only the controls named with `--cis`, if there are any
7. Format and output via the chosen reporter, showing only the severities named with `--severity`
8. Pick the exit code: 1 if a finding reaches `--fail-on`, 2 if something could not be scanned

Steps 6 and 7 look alike, but only step 6 changes what step 8 sees. `--cis` says what the scan is about. `--severity` says what you want to read, and a CRITICAL finding is no more acceptable because somebody asked for a report with MEDIUM ones only.

What both have in common: the findings they take out are counted, and the report says so. Otherwise an empty report could mean that everything is fine, or that you asked for the wrong thing.

## Why a Single Docker Client

The Docker SDK uses HTTP connections over a Unix socket. Creating multiple clients would mean multiple connections, which wastes resources and can hit connection limits.

```go
// internal/docker/client.go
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
    return instance, initErr
}
```

The `sync.Once` ensures only one client exists for the entire program. Every call to `NewClient()` returns the same instance. This is safe because the Docker SDK client is thread safe.

Docker daemons and clients can have different API versions, and a daemon refuses requests for a version it does not know. The client therefore asks the daemon with its first request and uses the highest version both sides support. The oldest one it speaks is 1.40, which came with Docker 19.03 in 2019.

## Concurrency Model

A scan consists of independent parts. Containers, images, and the daemon are one analyzer each, and every `--file` adds another. None of them needs a result of the others, so they run at the same time.

The scanner uses `golang.org/x/sync/errgroup` for that:

```go
// internal/scanner/scanner.go
func (s *Scanner) runAnalyzers(ctx context.Context, analyzers []analyzer.Analyzer) []analyzer.Result {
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

    return results
}
```

### Why errgroup instead of raw goroutines

Raw goroutines require manual coordination:
- You need a WaitGroup to know when all goroutines finish
- You need a semaphore to limit how many run at once

errgroup handles both:
- `g.Wait()` blocks until all goroutines complete
- `g.SetLimit(n)` caps concurrent goroutines (built in worker pool)

The limit comes from `--workers`, and it has a trap. With `SetLimit(0)` the first `g.Go` waits for a free slot that never comes, and because nothing in there looks at the context, not even Ctrl-C ends the wait. `Validate` in `internal/config/config.go` therefore refuses a number below 1 before the scan starts. Anything above 50 (`MaxWorkers`) counts as 50. The default is 20.

errgroup can also cancel the whole group on the first error, through `errgroup.WithContext`. The scanner does not use that on purpose. One unreadable Dockerfile should not abort the container scan, so the goroutines always return nil and keep the error in the `Result`.

### Why every goroutine writes to its own slot

Each goroutine writes `results[i]` and nothing else, so no lock or channel is needed. The results also stay in the order of the analyzers, no matter which one finishes first.

`i` and `a` are safe to use inside the closure because Go creates new ones for every iteration. Before Go 1.22 all iterations shared one variable, and every goroutine could end up with the last analyzer. That is why code written for older versions has an extra `a := a` at the top of such loops.

### What stays sequential

Inside an analyzer, one thing happens after the other. The container analyzer inspects the first container, then the second, and so on, so a host scan never has more than three requests to the daemon open. That is why there is no rate limiter: there is nothing to limit.

It is also fast enough on one machine. A local daemon answers an inspect request in well under a millisecond, so a scan of 1,000 containers takes less than a second. The findings come out in the order of the containers without any sorting.

It gets slow when `DOCKER_HOST` points to another machine. Every inspect is then a round trip, and at 25 milliseconds each, the same 1,000 containers take 26 seconds. `--workers` does not help, because all of that happens in a single analyzer. [Challenge 4.1](./04-CHALLENGES.md) is about changing that.

## The Analyzer Interface

All analyzers implement the same interface:

```go
// internal/analyzer/analyzer.go
type Analyzer interface {
    Name() string
    Controls() []string
    Analyze(ctx context.Context) (finding.Collection, error)
}
```

This abstraction lets the scanner treat all analyzers uniformly. It does not care if an analyzer inspects containers, parses Dockerfiles, or queries the daemon. They all take a context and return findings.

`Controls` names the CIS controls an analyzer checks. Analyzers only return problems, so an empty result means either that a control passed or that nobody looked. The registry cannot tell the two apart, because it describes all 117 controls and most of them have no check. With `Controls`, the scanner can refuse `--cis 2.2` before the scan starts.

Adding a new analyzer is straightforward:
1. Implement the interface
2. Add it to `buildAnalyzers()` in the scanner
3. If it gets its own `--target` value, add the name to `targetNames` in `internal/config/config.go`. `Validate` rejects every name that is not in there

The scanner never imports specific analyzer types beyond construction. It only works with the interface.

## How Container Analysis Works

The container analyzer demonstrates the typical flow:

```go
// internal/analyzer/container.go
func (a *ContainerAnalyzer) Analyze(ctx context.Context) (finding.Collection, error) {
    containers, err := a.client.ListContainers(ctx, true)
    if err != nil {
        return nil, err
    }
    a.readDefaults(ctx)

    var findings finding.Collection
    failures := a.reportMissing(containers)
    for _, c := range containers {
        if a.skip(c.Names) {
            continue
        }

        info, err := a.client.InspectContainer(ctx, c.ID)
        if errdefs.IsNotFound(err) {
            continue
        }
        if err != nil {
            failures = append(failures, err)
            continue
        }
        findings = append(findings, a.analyzeContainer(info)...)
    }
    return findings, errors.Join(failures...)
}
```

1. List all containers (including stopped ones)
2. Ask the daemon for the defaults it gives to every container
3. Note every `--include-container` pattern that matches none of them
4. Skip the containers that `--include-container` and `--exclude-container` rule out, and count them
5. Inspect each container for detailed configuration
6. Run security checks against the inspection data
7. Return the findings together with everything that could not be scanned

The two error branches mean different things. A container that is gone by the time it is inspected has nothing left to check, and on a busy host that happens all the time. Any other error means there is a container nobody looked at, and the caller has to know.

The same goes for the two filters. An `--include-container` pattern without a match means you wanted to see something that is not there, because of a typo or because docksec talks to a different daemon than you think. `reportMissing` returns an error for each of these patterns.

A container that a filter leaves out is no error, because you asked for that. But nobody looked at it either, so a report without findings says nothing about it. `skip` counts these containers, and every report names the option that left them out, as in `Left out by --exclude-container test-*: 4 containers`.

Each check method looks at specific fields:

```go
func (a *ContainerAnalyzer) checkPrivileged(target finding.Target, info container.InspectResponse) finding.Collection {
    if info.HostConfig.Privileged {
        control, _ := benchmark.Get("5.5")
        f := finding.New("CIS-5.5", control.Title, finding.SeverityCritical, target).
            WithDescription(control.Description).
            WithRemediation(control.Remediation).
            // ...
        return finding.Collection{f}
    }
    return nil
}
```

The check:
1. Examines a specific configuration field
2. If misconfigured, looks up the CIS control for context
3. Creates a finding with all relevant metadata

## The Finding Type

Findings carry everything needed to understand and fix an issue:

```go
// internal/finding/finding.go
type Finding struct {
    ID          string       // Unique hash for deduplication
    RuleID      string       // CIS control ID (e.g., "CIS-5.5")
    Title       string       // Short description
    Description string       // Full explanation
    Severity    Severity     // INFO, LOW, MEDIUM, HIGH, CRITICAL
    Category    string       // Grouping (Container Runtime, Dockerfile, etc.)
    Target      Target       // What was scanned (container:nginx, image:alpine, etc.)
    Location    *Location    // For files: path and line
    Remediation string       // How to fix it
    References  []string     // Links to documentation
    CISControl  *CISControl  // Original benchmark control
    Timestamp   time.Time    // When discovered
}
```

The ID is a hash of the rule, title, target, and location:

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

This makes findings stable across scans. The same issue produces the same ID, which is useful for tracking remediation over time.

It works only if a title is specific and stable. Specific, because two capabilities added to one container are the same rule on the same target, and only the title tells them apart. Stable, because anything that changes between two scans of the same host, such as a count or the order of a map, would turn an old finding into a new one.

## CIS Control Registry

CIS Docker Benchmark v1.6.0 has 117 controls organized by section. Rather than hardcode them everywhere, they live in a central registry:

```go
// internal/benchmark/controls.go
var controlRegistry = make(map[string]Control)

func Register(c Control) {
    controlRegistry[c.ID] = c
}

func Get(id string) (Control, bool) {
    c, ok := controlRegistry[id]
    return c, ok
}
```

Controls register themselves during `init()`:

```go
func init() {
    registerHostControls()
    registerDaemonControls()
    registerContainerRuntimeControls()
    // ...
}

func registerContainerRuntimeControls() {
    Register(Control{
        ID:          "5.5",
        Section:     "Container Runtime",
        Title:       "Ensure that privileged containers are not used",
        Severity:    finding.SeverityCritical,
        Description: "Privileged containers have all Linux kernel capabilities...",
        Remediation: "Do not run containers with --privileged flag...",
        // ...
    })
}
```

When an analyzer finds an issue, it looks up the control:

```go
control, _ := benchmark.Get("5.5")
```

This keeps the rule metadata in one place. If CIS rewords a control, you change the registry, not every analyzer.

The numbers are the weak spot, because CIS renumbers controls between versions and a wrong number still finds some control. `controls_test.go` therefore compares the registry with the published v1.6.0 list, and the analyzer tests check that the rule ID and the control on a finding agree.

The other weak spot is the advice, because it ages without anybody touching it. Docker removes commands and options, and a user who follows an old remediation gets an error, or a false sense of security. So the texts describe Docker 29, not the Docker the benchmark was written for. `controls_test.go` takes every `docker` and `dockerd` command out of the descriptions and remediations and looks it up in `internal/benchmark/testdata/docker-29.txt`, a list of the options that Docker 29 has.

## Reporter Abstraction

Output formats vary wildly (terminal colors vs JSON vs JUnit XML), but they all do the same thing: take findings and produce output.

```go
// internal/report/reporter.go
type Reporter interface {
    Report(content Content) error
}

// internal/report/content.go
type Content struct {
    Findings finding.Collection
    LeftOut  []Omission
    Failures []error
}
```

`Failures` are the targets that could not be scanned. `LeftOut` has an entry for every filter: the findings that `--cis` and `--severity` took out, and the number of containers that `--include-container` and `--exclude-container` skipped. Both come along with the findings, so every format has to deal with them.

Each format implements this interface:
- `TerminalReporter` prints text for people, with ANSI colors if there is a terminal
- `JSONReporter` marshals to JSON
- `SARIFReporter` produces SARIF for GitHub Security
- `JUnitReporter` produces JUnit XML for CI

The scanner picks a reporter at startup based on `--output`:

```go
reporter, err := report.NewReporter(cfg)
```

Adding a new format means implementing Reporter and updating the factory function. The rest of the codebase stays unchanged.

An unknown format is an error right away, but the output file is not touched yet. Opening a file for writing empties it, so the reporter does that when it has something to write. A scan that fails because Docker is down leaves the previous report as it was.

### When there are too many findings

One compose file of 1 MB can describe almost 100,000 services, each of them without the five settings docksec asks for. Half a million findings are a JSON document of more than 500 MB, and GitHub rejects a SARIF file with more than 25,000 results. So there has to be a limit, and `MaxListedFindings` sets the same one for every format.

A limit is easy to get wrong. If you keep the first 25,000 findings, a privileged container at the end of the file disappears, and the report shows nothing but MEDIUM. `list` in `internal/report/content.go` sorts them first and keeps the worst ones. It returns the others as one more entry of what was left out:

```go
sorted := c.Findings.WorstFirst()
return sorted[:limit], append(slices.Clip(c.LeftOut), Omission{
    By:       fmt.Sprintf("the limit of %d findings per report", limit),
    Findings: sorted[limit:],
})
```

Only the list gets shorter. `Content.Findings` still has all of them, so the totals in the summary are true, and `--fail-on` sees every finding.

## Graceful Degradation

Some data is not always available. Many people put a proxy in front of the Docker socket that allows `/containers` but not `/info`. The container analyzer reads `/info` for two details that `docker inspect` does not show: the seccomp profile a container gets if it names none, and whether the daemon sets `no-new-privileges` for every container.

```go
// internal/analyzer/container.go
func (a *ContainerAnalyzer) readDefaults(ctx context.Context) {
    info, err := a.client.Info(ctx)
    if err != nil {
        return
    }
    options := security.DecodeOptions(info.SecurityOptions)
    _, a.restrictedByDefault = findSecurityOption(options, noNewPrivileges)
    a.defaultSeccomp = defaultSeccompProfile(options)
}
```

Without the answer the scan goes on and judges each container by its own options. The pattern: require critical data, and do without the rest.

What matters is the value you fall back to. Here it is the zero value of both fields, "not restricted" and "no profile known". That can lead to a finding that is not justified, and somebody will look at it. The opposite would hide a container that has no protection at all. If you don't know, assume the answer that leads to a finding.

## Error Handling Philosophy

The codebase follows Go conventions:
- Return errors up the call stack
- Wrap errors with context using `fmt.Errorf("doing X: %w", err)`
- Let callers decide what to do with errors

Analyzer failures do not stop the scan:

```go
// internal/scanner/scanner.go, runAnalyzer
result.Findings, result.Error = a.Analyze(ctx)
if result.Error != nil {
    s.logger.Warn("analyzer failed", "name", a.Name(), "error", result.Error)
}
return result
```

One broken analyzer should not prevent others from running. The scan continues, logs the failure, and includes whatever findings succeeded.

But a scan with a gap must never look like a clean one. "No security issues found" is true for a healthy host and for a mistyped file name, and a CI job cannot tell them apart. So every failure also ends up in the report, and `Run` returns an error once the report is written:

```go
if err := s.checkFailThreshold(inScope); err != nil {
    return err  // ExitError, exit code 1
}
if len(content.Failures) > 0 {
    return errIncomplete  // Exit code 2
}
```

A gap does not need a failed read. A compose file with `include` or `extends: {file: ...}` parses without an error, but some of its services, or some of their settings, are in a file docksec does not open. The compose analyzer returns an error for each of those files, next to the findings it has.

`main.go` exits with 1 only for an `ExitError`. Every other error, from a missing file to an unknown flag, exits with 2. A pipeline can then tell "we found something" from "we did not look everywhere". When both are true, the findings win.

Options get the same treatment. If docksec ignored a value it does not know, `--fail-on critcal` would switch the check off and every build would pass. So `Validate` in `internal/config/config.go` rejects unknown targets and severities, and `requireChecks` in the scanner rejects a CIS control that nothing in the scan checks. Both run before the first analyzer does, and both lead to exit code 2.

The same goes for commands. `docksec benchmark` has nothing to run itself, it only groups `list` and `show`. For such a command Cobra prints the help and reports success, whatever word comes after it. `newRootCmd` gives it `cobra.NoArgs`, so `docksec benchmark shwo 5.5` is an error too.

## Timeouts

Docker API calls have timeouts to prevent hangs:

```go
// internal/config/constants.go
const (
    DefaultTimeout    = 30 * time.Second
    InspectTimeout    = 10 * time.Second
    ConnectionTimeout = 5 * time.Second
)

// internal/docker/client.go
func (c *Client) InspectContainer(ctx context.Context, containerID string) (container.InspectResponse, error) {
    inspectCtx, cancel := context.WithTimeout(ctx, config.InspectTimeout)
    defer cancel()

    result, err := c.api.ContainerInspect(inspectCtx, containerID, client.ContainerInspectOptions{})
    // ...
}
```

Each operation creates a derived context with a specific timeout. If the Docker daemon is slow or stuck, the call times out rather than blocking forever.

The `defer cancel()` is important. Even if the call completes before the timeout, you must call cancel to release the timer resources. Without it, you leak goroutines.
