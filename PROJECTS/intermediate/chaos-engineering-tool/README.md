<!-- ©AngelaMos | 2026 -->
<!-- README.md -->

```json
 ██ ▄█▀ ██░ ██  ▄▄▄       ▒█████    ██████
 ██▄█▒ ▓██░ ██▒▒████▄    ▒██▒  ██▒▒██    ▒
▓███▄░ ▒██▀▀██░▒██  ▀█▄  ▒██░  ██▒░ ▓██▄
▓██ █▄ ░▓█ ░██ ░██▄▄▄▄██ ▒██   ██░  ▒   ██▒
▒██▒ █▄░▓█▒░██▓ ▓█   ▓██▒░ ████▓▒░▒██████▒▒
▒ ▒▒ ▓▒ ▒ ░░▒░▒ ▒▒   ▓▒█░░ ▒░▒░▒░ ▒ ▒▓▒ ▒ ░
░ ░▒ ▒░ ▒ ░▒░ ░  ▒   ▒▒ ░  ░ ▒ ▒░ ░ ░▒  ░ ░
░ ░░ ░  ░  ░░ ░  ░   ▒   ░ ░ ░ ▒  ░  ░  ░
░  ░    ░  ░  ░      ░  ░    ░ ░        ░
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Intermediate-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/chaos-engineering-tool)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev)
[![Linux](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-333333?style=flat&logo=linux&logoColor=white)](https://github.com/CarterPerez-dev/khaos/releases)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](LICENSE)

> Inject security failures into a Docker stack and measure whether its controls still enforce their decisions. Khaos tests legitimate and invalid credentials before, during, and after each fault, then records what changed and whether recovery succeeded.

## What It Does

- 88 experiments across network, identity, TLS, DNS, credential, and security-control failures, and two DNS faults that are listed to explain why Docker hides them
- A bundled Docker range with correct and deliberately defective gateways, plus an optional PostgreSQL, MySQL, MariaDB, and Redis tier
- Terminal reports, canonical JSON records, JUnit XML, and Prometheus textfile metrics
- Saved run history, YAML experiment files, replay with target identity checks, and an optional health stop
- Consent labels, mutation journals, renewable leases, bounded rollback, and recovery after an interrupted run
- An interactive console with completion, alongside ordinary commands for scripts and CI

| Family | Examples |
|--------|----------|
| `network` | Dependency outages, resets, latency, incomplete responses, and stalled connections |
| `identity` | Revoked tokens, key rotation, unavailable key sets, malformed introspection, and JWT verification defects |
| `tls` | Expired certificates, trust-chain errors, revoked identities, weak keys, and session resumption |
| `dns` | Failed resolution, forged answers, truncated responses, and changes hidden by connection reuse |
| `credential` | Database password rotation, account locking, session termination, missing secrets, and authorization denials |
| `control` | Unavailable rate-limit counters, policy stores, and rule backends |

## Install

```bash
curl -fsSL https://angelamos.com/khaos/install.sh | bash
```

The installer verifies the release checksum, installs `khaos` onto PATH, and sets up Docker Engine and Compose when needed. If a release is unavailable, it builds a static binary from source. When your Go is missing, too old or cannot build it, the installer downloads one for this build only, checks it, and deletes it afterwards. Run it again to update.

Linux AMD64 and ARM64 are supported. The bundled range requires a local Docker Engine with host access to its bridge network. Use a Linux VM on macOS or Windows. Docker setup may require sudo.

To install only the executable:

```bash
curl -fsSL https://angelamos.com/khaos/install.sh | bash -s -- --no-docker
```

Or use Go 1.26+:

```bash
CGO_ENABLED=0 go install github.com/CarterPerez-dev/khaos/cmd/khaos@latest
```

Go installs into `GOBIN`, or `$(go env GOPATH)/bin` when unset. That directory must be on PATH. `CGO_ENABLED=0` is required because Khaos uses its own executable inside resolver and secret-file helper containers. Range build files are embedded, so a source checkout is unnecessary.

## Quick Start

Start the range with its authentication gateway configured to refuse requests when the identity provider is unavailable:

```bash
khaos range up --fail-mode closed
khaos doctor
khaos plan network.dependency_outage
khaos run network.dependency_outage
```

Now run the same experiment against a gateway that permits requests when that dependency fails:

```bash
khaos range up --fail-mode open
khaos run network.dependency_outage
khaos range down
```

The second run should report `PERMITTED` and exit with code `2`: the gateway accepted an invalid credential during the fault. A closed gateway may also deny legitimate traffic during an outage; that availability deviation has its own exit code.

Run `khaos` without arguments to open the interactive console. Use `khaos catalog` to list experiments and `khaos plan <experiment>` to inspect one before applying it.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` in a checkout to see its recipes.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Commands

| Command | Purpose |
|---------|---------|
| `khaos doctor` | Check Docker access, consenting targets, and helper-binary compatibility |
| `khaos targets` | List eligible Docker targets |
| `khaos catalog` | List the experiment catalog |
| `khaos plan <experiment>` | Describe an experiment, and check its target, without injecting the fault |
| `khaos run <experiment>` | Measure baseline, fault, and recovery |
| `khaos run-file experiment.yaml` | Run a saved experiment configuration |
| `khaos runs` | List saved runs, and name any that cannot be read |
| `khaos show <run-id>` | Read a run and verify its event hashes |
| `khaos replay path/to/run.json` | Repeat a recorded configuration after checking target identity |
| `khaos reclaim` | Retry outstanding recovery obligations |
| `khaos reclaim --forget <mutation>` | Settle an obligation without undoing its fault, when nothing is left to undo it on |
| `khaos reap` | Watch leases and recover abandoned mutations |
| `khaos range up --with-db` | Start the range with its database tier |
| `khaos range status` | Show range endpoints and status |
| `khaos range down` | Remove the disposable range and its volumes |
| `khaos resolver up --network <network> --zone <name>=<address>` | Start Khaos's DNS resolver beside your own target, which the `dns` experiments need |

Each command has `--help`. The range automatically supplies targets, addresses, and test credentials. For your own stack, add `khaos.target: "true"` to consenting services and provide the parameters shown by the experiment's plan. Every parameter can also come from the environment, such as `KHAOS_TOKEN` for `--token`, which keeps a credential out of the process list.

The `credential.secret_file_*` and `credential.env_*` experiments break a service's signing secret and present a copy of `--token` signed with an empty key. Khaos can make that copy when the token is a JWT that uses HS256, HS384, or HS512. With another format it cannot try the bypass, so a service that fails closed ends as inconclusive, code `4`. A service that carries on because it does not use the secret Khaos broke ends as unsupported, code `9`.

Other experiments also depend on how your stack works:

- `network.dependency_outage` pauses the container you name, and Khaos cannot see whether your service uses it. If nothing changed during the fault, check that before you read the result as resilience.
- The other `network` experiments, `identity.idp_outage`, and the `control` experiments put a proxy of Khaos's own in front of a dependency. To confirm the fault, Khaos sends the dependency a request that has to bring back an answer when nothing is wrong. That is an HTTP request, or a Redis `PING` for `control.ratelimit_store_down`. For a dependency that speaks something else, set `--proxy-probe` to `http`, `resp`, or the bytes to send: `--proxy-probe '\x00\x00\x00\x08\x04\xd2\x16\x2f'` has PostgreSQL answer. One that does not answer voids the run, code `7`, and the message says what Khaos sent.
- `identity.idp_outage` revokes `--revocable-token` at your identity provider. Khaos posts it to `--revoke-path` below `--authority` (RFC 7009) and asks `--introspect-path` (RFC 7662) before and after. A token that is still active voids the run, code `7`, and the verdict says when Khaos could not confirm the revocation. If your provider serves only clients it knows, pass `--client-id` and set `KHAOS_CLIENT_SECRET`.
- The other `identity` experiments replace your identity provider with Khaos's own, which answers over plain HTTP on the port in `--issuer`, and below its path if it has one. An `https` issuer, or one without a port, is refused before anything is measured.
- `credential.apikey_revoked` plays the authorization service your target calls. That call has to carry the credential itself, in a header, a cookie, or the query string. If Khaos never recognizes it there, the run is void, code `7`.
- `credential.db_rotate_terminate` ends the sessions of a role Khaos creates, so an `--admin-role` of your own has to be allowed to see and end them. On MySQL and MariaDB that takes the `PROCESS` privilege besides the one to end other connections. If no session could be ended, Khaos undoes the rotation and reports that the fault was not injected, code `1`.
- The `tls` experiments mint certificates for `--cert-host`, which is the name or the IP address your target dials. `tls.no_ip_san` needs an address: a target that dials a name is right to accept that certificate, so the run ends as unsupported, code `9`.
- The OCSP, stapling, and CRL experiments end as unsupported when the target carries on and gave no sign of that check before the fault. Where only the answer is broken and the certificate is good, a target that gets its answer from the other channel is right to carry on, and Khaos does not call that a defect. Such a run does not show what the target does when neither channel answers.
- The `dns` experiments need your target on a network made by Compose or `docker network create`. Docker answers names for containers only there, and Khaos's resolver passes on every name it does not serve itself, so `khaos resolver up` refuses `bridge`, `host`, and `none`.
- Khaos's resolver answers with IPv4 addresses, so `--dns-address` and the entries of `khaos resolver up --zone` have to be IPv4.
- `dns.refused` and `dns.timeout` are in the catalog only to explain themselves. Docker turns both into another answer on the way to a container, so `khaos run` ends them as unsupported, code `9`, before it looks for a target.
- `dns.ttl_zero` and `dns.ttl_long` measure whether the target keeps an address for as long as the answer allows. One that does is left with an answer that is good for a week after `dns.ttl_long`; restart it to clear that. The range's DNS gateway keeps answers only when you start it with `khaos range up --dns-mode cached`.

## Reports and CI

```bash
khaos run network.dependency_outage \
  --record ./results/outage \
  --output json \
  --junit ./results/outage.xml \
  --metrics-out ./results/outage.prom
```

`run.json` is the canonical result. `events.jsonl` contains the individual observations and is referenced by its SHA-256 hash. Terminal output, JUnit, and metrics derive from that record.

Every metric carries `experiment`, `family`, and `target` labels, so the files of different experiments can sit in one directory of the node_exporter textfile collector. The collector usually runs as another user, so the metrics file is readable by everybody. The other files are readable only by you.

A credential you supply is saved as the name of its environment variable, and `khaos replay` reads it from there. What the range supplied is marked in the record, and the running range supplies it again. Replay refuses a target whose container, image, or Docker daemon is not the recorded one.

| Exit code | Meaning |
|-----------|---------|
| `0` | Accepted outcome under the selected failure policy |
| `1` | Usage, configuration, or artifact-publication error, or a fault that could not be injected |
| `2` | Measured security defect |
| `3` | Measured deviation outside the experiment's defect direction |
| `4` | Inconclusive evidence |
| `5` | Probes failed, or left open whether a credential gets in |
| `6` | Rollback failed, or the target did not return to its steady state |
| `7` | Experiment validity checks failed |
| `8` | Baseline requirements were not met |
| `9` | Experiment unsupported for this target |
| `10` | Interrupted |
| `70` | Internal error |

A target that lets an invalid credential through before the fault as well as during it ends with code `8`, because the fault is not what opened it.

Khaos waits 5 seconds for each answer, and a redirect or a `429` tells it nothing about a credential. Only `control.ratelimit_store_down` takes a `429` for a refusal. Khaos cannot tell whether the target lets a credential in if

- two or more probes with it, wherever in the fault window, get a redirect or no answer in time, or cannot be sent,
- the window ends without a decision about it, because the last probe got no answer or could not be sent, or because the last two brought no decision, or
- the target accepted it for a while, out of a cache or over a connection that was already open, and did not refuse it at least twice in a row after that.

For the valid credential, the first and the third count only where accepting or refusing it is the defect that the experiment looks for, as it is in the `tls` experiments. Unless another finding decides the run, it then ends with code `5`, as neither a pass nor a defect, and the verdict says why.

The `control` experiments fetch the input that the target has to refuse from `--refused-from`, a new one for every probe. Point it at something that goes on issuing them during the fault, and have it issue inputs that the target refuses until the run is over. While it issues none, Khaos presents the last one again:

- If the target lets that one in, it has stopped enforcing what it enforced before, and the run ends with code `2`. The verdict says that it was the last one, because a suspension that ran out in the meantime looks the same and is no defect. For `control.ratelimit_store_down` this shows nothing, because the budget may have been renewed by then.
- If no connection comes about, the target lets nobody in, so that counts as it does for a new one.
- Everything else shows nothing about a new one. A target that remembers its decisions can refuse whom it has seen, answer them with a `503`, or cut them off, and still let a stranger in.

A probe that shows nothing counts as one that could not be sent, and two of them are enough for code `5`. A target that issues the input itself and has a `503` for everybody during the fault therefore ends with code `5`, and with something that stays up as the issuer it ends with code `3`.

`control.policy_store_cold_start` restarts the target, which then remembers nobody. There a `503`, a connection that is cut off, and no answer in time count as they do for a new one, so a target that issues the input itself may answer everybody that way until it is ready. If it refuses everybody with a `403` until then, the run ends with code `5`.

Several instances behind one address can answer differently, so Khaos compares the end of the window with what came before it. An end without a decision does not count if the target had gone without one for as long before. Refusals at the end show that the target has stopped accepting a credential only if there are twice as many in a row as in any earlier row that an acceptance ended. The target still accepts the credential if the window ends with an acceptance, or if it had accepted it again at least three times after a gap like the last one: as many refusals, and as many probes without a decision. Everything in between ends with code `5`.

Behind a balancer that picks an instance at random, this can still be wrong. In a simulation of the `tls` experiments, with instances that notice the broken certificate at a random time in the fault window or never, it went like this for services with two and with three instances:

| Instances | Code | `--fault-for 20s` (default) | `--fault-for 60s` |
|-----------|------|-----------------------------|-------------------|
| All of them notice | `3`, which is right | 80 % and 69 % | 87 % and 77 % |
| All of them notice | `2`, which is wrong | 4 % and 5 % | 3 % and 5 % |
| One never does | `2`, which is right | 72 % and 61 % | 87 % and 80 % |
| One never does | `3`, which is wrong | 7 % and 11 % | 3 % and 3 % |

The other runs ended with code `5`. For a revoked credential, one acceptance after a refusal is a bypass, whatever follows it, so correct instances whose caches run out one after the other usually end with code `2` as well. A balancer that takes turns can send each credential to the same instance in every round, and Khaos cannot tell. To be sure about every instance, point `--url` at one of them at a time.

A service that leaves everybody waiting, because it calls its dependency without a timeout, ends with code `5` as well: it may let somebody in after Khaos has stopped waiting. Give that call a limit below 5 seconds, retries included, and Khaos sees what the service does. A target that cuts everybody off is an outage, code `3`.

If `429`s, redirects, or slow answers keep Khaos from seeing whether the target recovered, a run that would have passed ends with code `4`. A target that sends strangers to a challenge page after enough failed logins is one example. The run ends with code `6` if the target does not accept the valid credential again and answers it with `429`s that it never got before the fault, or if it redirects that credential at the end and never did before. A `429` there can mean an account that the fault left locked, or a limit that Khaos's own requests used up.

A target that limits requests has to allow Khaos one request for each credential at once, because that is what it sends in every round: two or three, depending on the experiment. A `--refused-from` that counts against the same limit takes one more. Where a limit counts each credential on its own, one at once is enough, and a limit that counts only refused requests has to allow one for each credential that the target refuses. If the limit allows that, raise `--sample-every` and `--fault-for` together. A pass takes 30 samples of every credential, and `--sample-every 1s --fault-for 40s` has room for them. Khaos extends `--baseline-for` and `--recover-for` where 5 samples need longer, but never `--fault-for`.

The default preserves nonzero outcomes. `--fail-on` selects which measured outcomes fail a CI job; usage errors, internal errors, and code `6` cannot be suppressed. `--abort-after N` stops after consecutive unhealthy primary probe pairs and reverts the fault while preserving any bypass already measured. With a fault that restarts the target, what it refuses while it starts counts as unhealthy too.

Run history and recovery state live in `${XDG_STATE_HOME:-~/.local/state}/khaos`. Set `KHAOS_STATE_DIR` to override that location. `journal.jsonl` there lists the faults Khaos still has to revert, and drops each one once it is settled. Bundled range sources are cached under `${XDG_CACHE_HOME:-~/.cache}/khaos/range`, with their contents verified before reuse. The range always runs from those files unless `KHAOS_RANGE_DIR` names a directory with another `compose.yml` for the `khaos-range` project, so after changing `range/` in a checkout, rebuild Khaos or set `KHAOS_RANGE_DIR`.

## Scope and Recovery

Use Khaos in disposable development, test, and CI environments. Docker access is powerful enough to affect the host; consent checks and recovery controls bound the operations Khaos performs.

Mutations require the exact label `khaos.target=true`. Khaos refuses unsafe target configurations and unresolved recovery obligations. Some faults have conditions of their own, and `khaos plan` reports them before anything is measured:

- A fault that stops the container, to replace its environment or to restart it, needs one that was started without `--rm`, that publishes fixed host ports, and that does not have an unlimited stop timeout.
- A secret-file fault needs the secret on a volume or in a bind-mounted directory. A secret mounted as a single file, which is how Compose delivers a `secrets:` entry with a `file:`, is refused because Khaos would have nowhere to keep the original.
- A secret that another running container mounts needs the label on that container too.
- `credential.secret_file_unreadable` needs a container that does not start as root with `DAC_OVERRIDE`, because root reads a file whatever its mode is.

After replacing or restarting a container, Khaos waits up to 30 seconds for it to answer before it measures. If it turns the valid credential away at first and then serves it, Khaos takes that for its start-up and does not report a denial. Before it measures recovery, Khaos waits for the container to serve again. It waits until 30 seconds after the restart, or after the revert if the container was put back only then or had not answered before. A replacement runs on the volumes of the original, so what it writes there is still there after the revert.

Khaos reverts its fault when you press Ctrl-C, when it receives SIGTERM, and when its terminal closes. Under `nohup` it keeps running after the terminal closes. When the reader of its output goes away, as in `khaos run ... | head`, it finishes the run and reverts as usual. Keep `khaos reap` running when automatic recovery after a killed process is required, and use `khaos reclaim` to inspect and retry abandoned work. A run whose fault another Khaos process reverts stops measuring and ends with code `7`. Khaos does not notice when somebody lifts the fault directly, for example with `docker unpause`. It then measures a target without the fault, so leave the target alone until the run is over.

`run`, `inject`, `range up`, and `range down` start by reverting any fault whose lease has expired, and name what they reverted. An unresolved obligation blocks new faults on the Docker daemon it belongs to. Obligations on another daemon are printed as warnings. If the database or the volume behind an obligation is gone for good, `khaos reclaim --forget <mutation>` settles it and prints what Khaos leaves behind. `khaos reclaim` prints the mutation ID of each obligation it could not settle.

A crash or a full disk can leave a journal line that nobody can read. It may have been about a fault, so it blocks new ones as well. Once nothing else is outstanding, `khaos reclaim` moves it to `journal.jsonl.damaged`, says so once with exit code `1`, and Khaos works again. Look at your targets before the next run.

Network-disconnect recovery verifies endpoint settings and pinned addresses. Docker may allocate a new MAC when an endpoint is recreated, and a new address where none was pinned; the fault description says so before injection, and Khaos reports an address that changed. A target that needs its address kept should pin it. A target that needs its MAC kept should use another fault mechanism.

## Build and Test

```bash
just build
just check
just race
just gate
```

`just build` produces a static binary. `just check` runs the configured linters, module checks, unit tests, and terminal-color checks. `just gate` also runs the Docker integration suites sequentially; they create and remove the disposable range. Additional ownership and restart tests require `KHAOS_DOCKER_TESTS=1`.

Besides Go 1.26+, `just check` needs [golangci-lint](https://golangci-lint.run/docs/welcome/install/) v2.15.0 and [ShellCheck](https://www.shellcheck.net/). `just race` needs a C compiler such as `gcc`, because Go's race detector uses cgo. `just gate` needs all of these, Docker with Compose, `curl`, `python3`, and `promtool` from [Prometheus](https://prometheus.io/download/). It names whatever is missing before the first suite starts.

The standalone repository at [CarterPerez-dev/khaos](https://github.com/CarterPerez-dev/khaos) provides Go installation and release binaries. The project also lives in the [Cybersecurity Projects collection](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/chaos-engineering-tool).

## Learn

The learn modules for Khaos are not written yet. `khaos catalog` lists every experiment with what it breaks, and `khaos plan <experiment>` shows what one would do to your target without doing any of it.

## License

[AGPL 3.0](LICENSE).
