# Test Fixtures

Files with known problems, and a few without any. Every credential in them is made up or a published example.

```
testdata/
├── compose/       # Compose files
├── containers/    # docker inspect output, one container per file
└── dockerfiles/   # Dockerfiles
```

## Expected Findings

| Fixture | Critical | High | Medium | Low | Info | What it shows |
|---------|----------|------|--------|-----|------|---------------|
| `compose/bad-caps.yml` | 7 | 3 | 5 | 0 | 0 | Capabilities that lead out of a container, `/dev`, kernel modules |
| `compose/bad-docker-socket.yml` | 5 | 5 | 5 | 0 | 0 | Privileged mode, the Docker socket, host network, and secrets in one service |
| `compose/bad-mounts.yml` | 14 | 4 | 6 | 0 | 0 | Runtime sockets and sensitive host directories |
| `compose/bad-no-limits.yml` | 0 | 0 | 5 | 0 | 2 | No limits, no user, writable root filesystem, and a privileged port that is open to everybody |
| `compose/bad-privileged.yml` | 4 | 2 | 5 | 0 | 0 | Privileged mode with the host's processes, IPC, and root directory |
| `compose/bad-secrets.yml` | 0 | 21 | 10 | 0 | 1 | Hardcoded credentials in environment variables |
| `compose/good-production.yml` | 0 | 0 | 0 | 0 | 0 | Two services with every setting docksec asks for |
| `containers/default-container.json` | 0 | 1 | 2 | 0 | 0 | Docker's own defaults are not mistaken for missing protection |
| `containers/privileged-container.json` | 9 | 6 | 4 | 0 | 0 | Nearly everything a container can get wrong |
| `containers/secure-container.json` | 0 | 0 | 0 | 0 | 0 | A hardened container with the seccomp profile that comes with Docker |
| `containers/unconfined-container.json` | 1 | 2 | 2 | 0 | 0 | Protection that was switched off, in several spellings |
| `dockerfiles/bad-add-command.Dockerfile` | 0 | 0 | 2 | 2 | 0 | ADD from a URL, and ADD where COPY would do |
| `dockerfiles/bad-privileged.Dockerfile` | 0 | 0 | 2 | 1 | 0 | A `latest` base image |
| `dockerfiles/bad-root-user.Dockerfile` | 0 | 0 | 1 | 1 | 0 | No USER and no HEALTHCHECK |
| `dockerfiles/bad-secrets.Dockerfile` | 0 | 19 | 5 | 1 | 0 | Credentials in ENV, and a token and a private key in RUN |
| `dockerfiles/good-minimal.Dockerfile` | 0 | 0 | 0 | 0 | 0 | The least a Dockerfile needs to pass |
| `dockerfiles/good-security.Dockerfile` | 0 | 0 | 0 | 0 | 0 | A Node.js image with a pinned base, its own user, and a health check |

`TestFixtures_MatchReadme` in `tests/integration/fixtures_test.go` scans every fixture and compares the result with this table. When a number changes, it fails and prints the row that would be right. Most rules can change without changing a number here, so each rule also has tests of its own next to its code.

The container fixtures are served by the fake daemon in `internal/docker/dockertest`. Its default seccomp profile is the built-in one of Docker, so that is what a container without a seccomp option has.

A credential can count more than once, for example by the name of its variable and by its format. To see the findings behind a number, scan the file:

```bash
go run ./cmd/docksec scan --file tests/testdata/compose/bad-secrets.yml
```

## What the Scan Leaves Out

Some fixtures have more problems than findings. Their comments say so where it is easy to expect one.

- **Variables of a container.** `privileged-container.json` has passwords in its environment, and none is reported. `docker inspect` mixes the variables of the image with those from `docker run`, and passing a secret at run time is what docksec recommends. The image scan looks at the variables that are baked in.
- **Restart policy and health check of a container.** Nothing checks them yet. The restart policy is an exercise in `learn/04-CHALLENGES.md`.
- **File permissions and packages in a Dockerfile.** docksec reads the instructions. It does not know what a `chmod 777` or an installed Docker CLI is for.

`default-container.json` must not lead to findings about its `docker-default` AppArmor profile, the seccomp profile it gets from the daemon, its volume, or its tmpfs mount. `unconfined-container.json` was started with `no-new-privileges=true`, so that must not be reported as missing. `bad-docker-socket.yml` has a list of ports, but it runs on the host's network, where Docker discards them. There must be no finding about them either.

## Adding a Fixture

1. Put the file into `compose/` (`.yml`), `dockerfiles/` (`.Dockerfile`), or `containers/` (`.json`, the object `docker inspect` prints, without the surrounding list)
2. Run `go test ./tests/integration`
3. Check the counts in the message, and add the row to the table
