# Core Security Concepts

This document explains the security concepts you'll encounter while building this project. These aren't just definitions. We'll dig into why they matter and how they actually work.

## Linux Capabilities

### What It Is

Linux capabilities split the monolithic root privilege into 41 discrete permissions. Instead of checking "is this process root?", the kernel checks "does this process have CAP_NET_ADMIN?" before allowing network configuration changes.

The capability model was introduced in kernel 2.2 (1999) to enable privilege separation. A web server on the host that binds to port 80 only needs `CAP_NET_BIND_SERVICE`, not full root access. A backup program only needs `CAP_DAC_READ_SEARCH` to read protected files.

### Why It Matters

Containers run with a default set of capabilities that enable common operations. Docker grants 14 of the 41 by default and drops the rest. Adding some of the dropped ones back can enable complete container escape.

When you run `docker run --privileged`, Docker grants all 41 capabilities. It also opens every device of the host and loosens AppArmor or SELinux, so the container has nearly the same access to the host as a process outside of it.

### How It Works

Capabilities are stored as 64-bit bitmasks in the process credential structure. The kernel checks these bits before privileged operations. `/proc/PID/status` shows them, here for the first process of a container that was started without options:

```bash
$ docker run --rm alpine:3.22 grep CapEff /proc/1/status
CapEff:	00000000a80425fb
```

Every capability has a number, and bit N of the mask stands for capability N. `CAP_SYS_ADMIN` is number 21:

```bash
$ echo $(( (0xa80425fb >> 21) & 1 ))
0
```

It is not granted. With `--cap-add=SYS_ADMIN` the mask becomes `a82425fb`, and the same calculation gives 1. `capsh --decode=a80425fb` prints the names of all the bits that are set.

`CapEff` is the effective set, which determines what the process can currently do. The other sets (`CapPrm`, `CapInh`, `CapBnd`, `CapAmb`) control capability transitions across exec() and privilege changes.

docksec does not read these masks. It looks at what somebody asked for when the container was created, which `docker inspect` lists under `CapAdd`. The `Capabilities` map in `internal/rules/capabilities.go` gives all 41 capabilities a severity level:

```go
"CAP_SYS_ADMIN": {
    Severity:    finding.SeverityCritical,
    Description: "Perform a range of system administration operations...",
}
```

It has one more entry, `CAP_ALL`, because Docker also accepts `--cap-add=ALL`. That grants every capability at once, so it is rated CRITICAL.

When scanning containers, `checkCapabilities` in `internal/analyzer/container.go` iterates added capabilities and creates findings for dangerous ones:

```go
for _, cap := range info.HostConfig.CapAdd {
    capName := strings.ToUpper(string(cap))
    capInfo, exists := rules.GetCapabilityInfo(capName)
    if !exists {
        continue
    }
    if capInfo.Severity >= finding.SeverityHigh {
        // Create finding with severity from capability database
    }
}
```

### Common Attacks

**Container escape via CAP_SYS_ADMIN**

This capability enables mounting filesystems. If the container also has the disk of the host, for example through `--device=/dev/sda1`, an attacker can mount the host's root filesystem inside the container:

```bash
# Inside container with CAP_SYS_ADMIN
mkdir /host
mount /dev/sda1 /host
chroot /host
# Now running on the host
```

On hosts with AppArmor, Docker's default profile forbids every mount, whatever the capabilities say. `--privileged` grants the capability and the disk, and switches the profile off.

The Shocker proof of concept from 2014 used `CAP_DAC_READ_SEARCH` in a similar way. With that capability a process may call `open_by_handle_at()`, which opens a file by its inode number instead of its path. A container only hides paths, so this reaches past it: the root directory of an ext4 file system always has inode 2, and from there the exploit walked to the host's `/etc/shadow`.

**Process injection via CAP_SYS_PTRACE**

With this capability, a process can use ptrace() to attach to any other process, read its memory, and inject code:

```c
ptrace(PTRACE_ATTACH, target_pid, NULL, NULL);
ptrace(PTRACE_POKETEXT, target_pid, address, shellcode);
ptrace(PTRACE_SETREGS, target_pid, NULL, &regs);
ptrace(PTRACE_CONT, target_pid, NULL, NULL);
```

An attacker in a container with `CAP_SYS_PTRACE` and `--pid=host` can inject into PID 1 on the host.

**Network manipulation via CAP_NET_ADMIN**

This capability allows modifying interfaces, routing tables, and firewall rules in the network namespace the container is in. An attacker can:

- Redirect traffic destined for other containers
- Create network tunnels to exfiltrate data
- Remove iptables rules that restrict the container

With `--net=host` that namespace is the host's, and all of this happens to the host.

### Defense Strategies

Drop all capabilities, then add back only what's needed. A program that does not run as root often needs none:

```bash
docker run --cap-drop=ALL --user nginx \
    --tmpfs /var/cache/nginx:uid=101 --tmpfs /run:uid=101 nginx:1.30-alpine
```

The two directories nginx writes to belong to its user, 101, here. Started as root, the same image needs `CHOWN`, `SETGID`, and `SETUID`, because nginx then gives its cache directories to that user and switches its workers to it.

Neither way needs `NET_BIND_SERVICE` for port 80. In a container with a network of its own, Docker lets every process open any port. Only with `--net=host` do the rules of the host apply.

This project detects when containers add dangerous capabilities. The severity comes from the capability database, not hardcoded logic. Adding a new risky capability just requires updating `internal/rules/capabilities.go`.

## Namespace Isolation

### What It Is

Linux namespaces provide separate views of system resources. Processes in different namespaces see different sets of PIDs, network interfaces, mount points, IPC objects, hostnames, users, cgroups, and clocks.

Docker creates 7 namespaces for each container by default:
- **PID namespace** - isolates process IDs
- **Network namespace** - isolates network interfaces
- **Mount namespace** - isolates filesystem mount points
- **IPC namespace** - isolates System V IPC and POSIX message queues
- **UTS namespace** - isolates hostname and domain name
- **Cgroup namespace** - hides the control groups of the host (on hosts with cgroup v2)
- **Time namespace** - isolates the monotonic and the boot clock, but not the time of day (since Docker 29.5, on Linux 5.6 or newer)

The **user namespace**, which isolates user and group IDs, is not among them. Unless the daemon is configured to remap users, root in a container is root on the host with fewer capabilities.

### Why It Matters

Sharing a namespace with the host breaks that isolation boundary. Running with `--pid=host` lets the container see all host processes. With `CAP_SYS_PTRACE`, it can inject into them.

`--net=host` puts the container on the host network stack. The container can now bind to any host port, reach services that only listen on localhost, and sniff the host's traffic. With `CAP_NET_ADMIN` it can reconfigure the host's network as well.

### How It Works

The kernel maintains a namespace inode for each namespace type. Processes belong to namespaces via these inodes. The `/proc/PID/ns/` directory exposes these as symlinks:

```bash
$ ls -l /proc/self/ns/
lrwxrwxrwx 1 user user 0 Jan 31 12:00 pid -> 'pid:[4026531836]'
lrwxrwxrwx 1 user user 0 Jan 31 12:00 net -> 'net:[4026531840]'
```

Containers in different namespaces have different inode numbers. `checkNamespaces` in `internal/analyzer/container.go` checks if containers share host namespaces:

```go
if info.HostConfig.NetworkMode == "host" {
    control, _ := benchmark.Get("5.10")
    f := finding.New("CIS-5.10", control.Title, finding.SeverityHigh, target)
    findings = append(findings, f)
}
```

Kubernetes manifests make this mistake often:

```yaml
spec:
  hostNetwork: true  # Shares host network namespace
  hostPID: true      # Shares host PID namespace
  containers:
  - name: monitor
    image: debug-tools
```

### Common Attacks

**Host process discovery via --pid=host**

With the host PID namespace, an attacker can enumerate all host processes, find sensitive services, and identify attack targets:

```bash
# Inside container with --pid=host
ps aux | grep -i password
ls -la /proc/*/environ | xargs grep -a SECRET
```

This exposes process command lines, environment variables, and open file descriptors.

**Network sniffing via --net=host**

On the host network namespace, the container can run packet capture tools to intercept traffic intended for other containers or the host:

```bash
tcpdump -i eth0 -w capture.pcap
# Exfiltrate capture.pcap later
```

This bypasses Docker's network isolation completely.

### Defense Strategies

Never share host namespaces in production. `checkNamespaces` flags four of them, the network, PID, IPC, and UTS namespace:

```go
if info.HostConfig.PidMode == "host" {
    // Creates HIGH severity finding for CIS 5.16
}
if info.HostConfig.IpcMode == "host" {
    // Creates HIGH severity finding for CIS 5.17
}
```

Two more can be shared, and docksec does not look at either: the user namespace with `--userns=host` and the cgroup namespace with `--cgroupns=host`. The check for the first one is an exercise, [Adding a New Container Check](./03-IMPLEMENTATION.md#adding-a-new-container-check).

For debugging, use `docker exec` to run tools in the container's namespaces rather than sharing the host's.

## Security Profiles (Seccomp, AppArmor, SELinux)

### What It Is

Security profiles enforce mandatory access control beyond traditional Unix permissions:

**Seccomp** (Secure Computing Mode) filters system calls using BPF (Berkeley Packet Filter) programs. It can block dangerous syscalls like `ptrace()`, `mount()`, and `reboot()`.

**AppArmor** restricts file access using path-based rules. A profile can allow reading `/etc/nginx/` but deny writing anywhere except `/var/log/nginx/`.

**SELinux** (Security-Enhanced Linux) enforces type-based mandatory access control. It uses security contexts like `system_u:object_r:httpd_sys_content_t:s0` to control access.

### Why It Matters

Without these profiles, a compromised container has full syscall access and can attempt container escape techniques. The default Docker seccomp profile blocks about 44 dangerous syscalls, but containers can run with `--security-opt seccomp=unconfined`.

### How It Works

Docker applies a default seccomp profile unless you override it. The profile is a JSON file defining allowed syscalls:

```json
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "architectures": ["SCMP_ARCH_X86_64"],
  "syscalls": [
    {
      "names": ["read", "write", "open"],
      "action": "SCMP_ACT_ALLOW"
    }
  ]
}
```

`checkSecurityOptions` in `internal/analyzer/container.go` checks for disabled profiles. Docker accepts both `seccomp=unconfined` and `seccomp:unconfined`, so each option is split into a name and a value first:

```go
for _, opt := range info.HostConfig.SecurityOpt {
    name, value := splitSecurityOption(opt)
    // name is "seccomp", "apparmor", or "no-new-privileges"
}
if seccompProfile == unconfinedProfile {
    // Creates HIGH severity finding
}
```

AppArmor profiles are text files, usually in `/etc/apparmor.d/`. Docker generates its own one, `docker-default`, and loads it straight into the kernel, so you will not find it there. It allows a lot and then takes some things back. These are a few of its lines:

```
profile docker-default flags=(attach_disconnected,mediate_deleted) {
  capability,
  file,
  deny @{PROC}/* w,
  deny mount,
  deny /sys/[^f]*/** wklx,
}
```

### Common Pitfalls

**Disabling seccomp for convenience**

Developers disable seccomp when troubleshooting without understanding the risk:

```bash
# Bad: Complete syscall access
docker run --security-opt seccomp=unconfined app

# Good: Custom profile with needed syscalls
docker run --security-opt seccomp=./custom-profile.json app
```

The project reports this as HIGH, for seccomp and for AppArmor.

**Relying on a default you didn't check**

A container without a seccomp option runs with the daemon's default profile. That is safe only if the daemon has one. `docker inspect` does not say, but `docker info` does:

```bash
$ docker info --format '{{.SecurityOptions}}'
[name=apparmor name=seccomp,profile=builtin name=cgroupns]
```

`readDefaults` in `internal/analyzer/container.go` asks for it once per scan. `checkDefaultSeccomp` then judges every container that has no profile of its own:

| Default of the daemon | Finding for the container |
|-----------------------|---------------------------|
| `builtin`, or a file with your own profile | none |
| `unconfined` | HIGH, because nothing filters its system calls |
| not known, for example because a proxy refuses `/info` | MEDIUM |

`--security-opt seccomp=builtin` makes a container independent of the daemon. It names the profile that comes with Docker, whatever the default is.

`checkSeccompDefault` in `internal/analyzer/daemon.go` looks at the daemon itself, which gets a finding of its own if its default is `unconfined`.

**Reading an empty AppArmor field as "no AppArmor"**

`docker inspect` lists `apparmor=...` under `SecurityOpt` only when somebody passed the option. The profile that is really applied is in `AppArmorProfile`, and for a plain `docker run` on an AppArmor host that is `docker-default`. The project reads that field, so a default container is not reported and one that runs `unconfined` is.

**Missing a setting that only the daemon knows**

`no-new-privileges` keeps a process from gaining rights it did not start with, for example through a setuid binary. You can set it for one container with `--security-opt no-new-privileges`, or for all of them with `"no-new-privileges": true` in `daemon.json`. In the second case `docker inspect` shows nothing. Only `docker info` does, so the project reads both.

The daemon applies its setting when it creates a container. A container that is older than the setting runs without it until you recreate it, and the Docker API does not show the difference.

### Defense Strategies

Always use security profiles in production. Start with Docker's defaults and customize only when needed. The project separates a profile that was switched off (HIGH) from one that it could not find out about (MEDIUM, seccomp only).

## Sensitive Path Mounts

### What It Is

Bind mounts expose host directories and files inside containers. Some paths give full host access if mounted, like `/var/run/docker.sock` (Docker control), `/proc` (process information), and `/` (entire filesystem).

### Why It Matters

The Docker socket is a UNIX socket that accepts Docker API commands. A container with this mounted can create new privileged containers, effectively escaping to the host:

```bash
# Inside container with /var/run/docker.sock mounted
docker run --privileged -v /:/host -it ubuntu chroot /host /bin/bash
# Now on the host
```

Portainer, Traefik, and many CI runners are started with this mount. A vulnerability in one of them is then a way onto the host.

The mount can go by another name. `docker run --use-api-socket`, and `use_api_socket: true` in a compose file, mount the same socket and add your registry credentials. docksec reports both.

### How It Works

Docker bind mounts are specified with `-v` or `--mount`. The Docker API includes mount information in container inspection:

```json
{
  "Mounts": [
    {
      "Type": "bind",
      "Source": "/var/run/docker.sock",
      "Destination": "/var/run/docker.sock"
    }
  ]
}
```

`checkMounts` in `internal/analyzer/container.go` checks each bind mount against a database of 200+ dangerous paths defined in `internal/rules/paths.go`:

```go
for _, point := range info.Mounts {
    if point.Type != mount.TypeBind {
        continue
    }
    source := point.Source
    if rules.IsDockerSocket(source) {
        // Creates CRITICAL severity finding
        continue
    }
    if rules.IsSensitivePath(source) {
        severity := rules.GetPathSeverity(source)
        // Creates finding with path-specific severity
    }
}
```

The type check matters. A named volume also has a source on the host, `/var/lib/docker/volumes/<name>/_data`, and `/var/lib/docker` is in the database. But Docker chose that directory for this one volume, so it exposes nothing else.

The rules database includes:

- Container runtime sockets (Docker, containerd, CRI-O, Podman), including rootless ones
- System directories (`/proc`, `/sys`, `/dev`)
- Configuration directories (`/etc`, `/root`)
- Kubernetes secrets (`/var/lib/kubelet`, `/etc/kubernetes`)
- Cloud provider credentials (`/root/.aws`, `/root/.kube`)
- CI/CD agent data (`/var/lib/jenkins`, `/home/runner`)

Each path has a severity level and description in the `SensitiveHostPaths` and `DockerSocketPaths` maps.

No list has every file on a host. A path that is not in the maps gets the rating of the closest directory above it that is, so `/etc/docker/daemon.json` counts as `/etc/docker`.

The other direction matters as well. `-v /run:/host/run` never mentions the Docker socket, but the container finds it at `/host/run/docker.sock`. A directory that contains a runtime socket or Docker's own data is therefore CRITICAL. That covers `/run`, `/var`, `/var/lib`, and `/run/user/1000`, where rootless Docker keeps its socket.

Compose files often write these paths relative to the home directory, as `~/.aws` or `$HOME/.ssh`. `checkVolumes` in `internal/analyzer/compose.go` looks them up as if they were under `/home`. In the same way, `$XDG_RUNTIME_DIR` stands for a directory under `/run/user`.

### Common Attacks

**Docker socket escape**

This is the most common container escape technique:

```python
# Python script inside container
import docker
client = docker.from_env()  # Uses /var/run/docker.sock

# Create privileged container with host filesystem mounted
container = client.containers.run(
    'ubuntu',
    'chroot /host /bin/bash',
    privileged=True,
    volumes={'/': {'bind': '/host'}},
    detach=True,
    stdin_open=True,
    tty=True
)
```

**Process memory access via /proc**

Mounting `/proc` exposes host process memory. Reading `/proc/PID/mem` can extract credentials, SSH keys, and other secrets from running processes.

**Kernel manipulation via /sys**

The `/sys` filesystem exposes kernel parameters. Writing to `/sys/kernel/` can disable security features, modify CPU settings, and trigger kernel vulnerabilities.

### Defense Strategies

Never mount the Docker socket unless the container specifically provides Docker-as-a-Service (like CI/CD runners). Even then, use alternatives like Docker's rootless mode, and for builds BuildKit's rootless mode or Buildah. For a tool that only reads, a proxy in front of the socket can let `GET` requests through and nothing else.

The project's path database is comprehensive. Adding a new dangerous path just requires an entry in `internal/rules/paths.go`. Write `/run` there, not `/var/run`, because that is the name the lookup uses for both.

## Secret Detection

### What It Is

Secrets are credentials embedded in Dockerfiles, environment variables, or docker-compose files. They include API keys, passwords, private keys, database URLs, and tokens.

### Why It Matters

Secrets in container images are easily discoverable. Anyone who can pull the image can extract the secrets:

```bash
docker history image:tag
docker inspect image:tag
docker run image:tag env
```

In 2023, researchers at RWTH Aachen University analyzed 337,171 images from Docker Hub and private registries. 8.5% of them contained secrets: 52,107 private keys and 3,158 API secrets. More than 275,000 hosts on the internet were using one of the leaked keys. ([Secrets Revealed in Container Images](https://arxiv.org/abs/2307.03958))

What one leaked credential can do showed at Tesla in 2018. Attackers found a Kubernetes console that was open to the internet without a password. One of the pods had AWS credentials in it, and those opened a storage bucket with sensitive data. The attackers also used the cluster to mine cryptocurrency. ([TechTarget on the RedLock report](https://www.techtarget.com/searchsecurity/news/252435506/Cryptojacking-attacks-hit-enterprises-cloud-servers))

### How It Works

This project uses three techniques for secret detection:

**Pattern matching** with 100+ regular expressions, the `SecretPatterns` slice in `internal/rules/secrets.go`:

```go
{
    Type: SecretTypeAWSKey,
    Pattern: regexp.MustCompile(`\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b`),
    Description: "AWS Access Key ID",
}
```

A pattern must also leave ordinary text alone, and Dockerfiles are full of checksums. `acca` is valid hex, for example. A version of this pattern that ignores case and has no `\b` around it finds an AWS key in about one of 1,500 SHA-256 sums.

**Entropy analysis** using Shannon entropy:

```go
// internal/rules/secrets.go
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

Long random secrets have high entropy, more than 4.5 bits per character. URLs and option lists can score just as high, so `IsHighEntropyString` only accepts values shaped like a token: no spaces, colons, or variables.

A short secret cannot get there. With 16 characters the most a string can reach is 4.0, when every character is different, and a name like `ProjectX-Backend1` comes close to that. What sets a random token apart is that it keeps switching between upper case, lower case, and digits, so the function counts that as well.

Neither test sees a hexadecimal key. Hex has only 16 different characters, which limits it to 4.0 bits, and it looks exactly like a checksum. Such a key is only found by its pattern or by the name of its variable.

**Variable names.** `DB_PASSWORD=hunter2` matches no pattern and has little entropy, but the name says what it is. Names also mislead, so the check looks at both sides of the `=`:

| Variable | Secret | Decided by |
|----------|--------|------------|
| `DB_PASSWORD=hunter2` | yes | |
| `PASSWORD_MIN_LENGTH=12` | no, a setting | `IsSensitiveEnvName` |
| `DB_PASSWORD_FILE=/run/secrets/db` | no, it says where the password is | `IsSensitiveEnvName` |
| `AZURE_TENANT_ID=1b2c...` | no, an identifier | `IsSensitiveEnvName` |
| `BASIC_AUTH=true` | no, a switch | `MayBeSecret` |
| `DATABASE_URL=postgres://db/app` | no, an address | `MayBeSecret` |
| `DATABASE_URL=postgres://app:hunter2@db/app` | yes, an address with a password | `MayBeSecret` |

An address can also carry the password as a parameter, as in `jdbc:postgresql://db/app?password=hunter2`. With `https` a path is enough to count as a secret, because the address of a webhook is all you need to use it.

An identifier says who somebody is and proves nothing. Whoever knows your Azure tenant ID, your OAuth client ID, or your Sentry DSN still cannot act as you. Some providers even hand out keys that are meant to be public, such as `pk_live_...` from Stripe. No pattern looks for any of these.

The API key of a Firebase app is public too, but docksec reports it. Google allows it in your code, as long as it is [restricted to Firebase services](https://firebase.google.com/docs/projects/api-keys). It starts with `AIza`, and so does every key for Gemini from before May 2026, which must never be there. The file does not say which one it is, so a person has to look. Newer keys for Gemini start with `AQ.` and are always a secret.

`checkSecrets` in `internal/analyzer/dockerfile.go` checks the name and the entropy of every variable an `ENV` or `ARG` line sets, and applies the patterns to the whole instruction:

```go
for _, variable := range cmd.Variables() {
    isRequested := cmd.Instruction == "ARG" && variable.Value == ""
    if rules.IsSensitiveEnvName(variable.Name) &&
        (isRequested || rules.MayBeSecret(variable.Value)) {
        // The name of a credential with a value that can be one
    }
    if rules.IsHighEntropyString(variable.Value, 16, 4.5) {
        // Check if value has high entropy
    }
}
for _, secret := range rules.DetectSecrets(literalText(cmd)) {
    // Create finding for each detected secret type
}
```

`ARG DB_PASSWORD` is reported although there is no value in the file. The line asks for one in the build command, and you will see below where that value ends up. `literalText` includes heredoc bodies, so a key written by `COPY <<EOF /root/.ssh/id_rsa` is found as well.

In compose files a variable is a secret only if its value is in the file. `${DB_PASSWORD}` is a reference and passes. `${DB_PASSWORD:-hunter2}` does not, because Compose uses `hunter2` whenever the variable is not set.

Images are checked for names and patterns too. Besides the variables, docksec reads the build history, which is what `docker history` prints. The build puts more in there than most people expect:

```
RUN |1 NPM_TOKEN=npm_aB3x... /bin/sh -c npm ci
```

`--build-arg NPM_TOKEN=...` is gone from the finished image's variables, but it is part of the command that used it.

### Common Patterns

The project detects:
- AWS keys: `AKIA...`, `aws_secret_access_key=...`
- GitHub tokens: `github_pat_...`, `ghp_...`, `gho_...`
- Google API keys: `AIza...`, and `AQ.Ab...` for Gemini since May 2026
- Private keys: `-----BEGIN PRIVATE KEY-----`
- JWTs: `eyJ...` (base64 encoded JSON)
- Database URLs: `postgres://user:pass@host/db`
- Generic patterns: `API_KEY=...`, `PASSWORD=...`

See `SecretPatterns` in `internal/rules/secrets.go` for the complete list.

Such a list ages. GitHub's fine-grained tokens start with `github_pat_`, not with `ghp_` like the older kind, and Cloudflare, Confluent, and Supabase have changed theirs as well. A pattern for the old form then finds nothing, and nobody notices. When you check the list, go by the documentation of the provider.

### Defense Strategies

Use Docker secrets or environment variables at runtime:

```bash
# Bad: Secret in Dockerfile
ENV API_KEY=sk-abc123

# Good: Secret from environment
docker run -e API_KEY=sk-abc123 app

# Better: Docker secrets (Swarm)
echo "sk-abc123" | docker secret create api_key -
docker service create --secret api_key app
```

A build that needs a secret gets it with `RUN --mount=type=secret`, which leaves nothing in the image or its history.

The project searches `ENV`, `ARG`, `RUN`, and `LABEL` instructions for hardcoded secrets, and the values of `ENV` and `ARG` for high-entropy strings. It does not judge the variables of a container: `docker inspect` mixes those from the image with those from `docker run`, and the second kind is the "good" example above.

## CIS Docker Benchmark

### What It Is

The CIS Docker Benchmark is a consensus-driven security configuration guide published by the Center for Internet Security. It provides 100+ controls across 7 sections:

1. Host Configuration
2. Docker Daemon Configuration
3. Docker Daemon Files and Directories
4. Container Images and Build Files
5. Container Runtime
6. Docker Security Operations
7. Docker Swarm Configuration

Each control has an ID (like "5.5"), title, description, and remediation steps. Version 1.6.0 marks a control as Automated when a tool can decide it, and as Manual when a person has to judge the result. In this project the `Scored` field is true for the automated ones.

The numbers depend on the version. "Ensure that privileged containers are not used" is 5.5 in v1.6.0 but 5.4 in v1.5.0, because v1.6.0 put the Swarm mode control first in section 5. Always quote the version next to the number.

A benchmark also ages. Control 4.5 of v1.6.0 asks for Docker Content Trust, which Docker shut down in 2026. docksec keeps the numbers and titles of v1.6.0, but its texts describe Docker 29. `docksec benchmark show 4.5` tells you not to turn Content Trust on, and what does the job now.

### Why It Matters

The benchmark represents industry best practices developed by security practitioners. Following it prevents common misconfigurations that lead to breaches.

It also helps in an audit. PCI DSS, for example, asks for configuration standards that match industry-accepted ones, and its guidance names CIS as a source. This project automates part of that check.

### How It Works

The project registers all 117 CIS controls in the `register*Controls` functions of `internal/benchmark/controls.go`. Each control includes metadata:

```go
Register(Control{
    ID:          "5.5",
    Section:     "Container Runtime",
    Title:       "Ensure that privileged containers are not used",
    Description: "Privileged containers have all Linux kernel capabilities...",
    Remediation: "Do not run containers with --privileged flag...",
    Severity:    finding.SeverityCritical,
    Scored:      true,
    Level:       1,
    References: []string{
        "https://docs.docker.com/reference/cli/docker/container/run/#privileged",
    },
})
```

Analyzers create findings that reference these controls:

```go
control, _ := benchmark.Get("5.5")
f := finding.New("CIS-5.5", control.Title, finding.SeverityCritical, target).
    WithDescription(control.Description).
    WithRemediation(control.Remediation).
    WithCISControl(control.ToCISControl())
```

The `--cis` flag limits a scan to some controls, as in `docksec scan --cis 5.5,5.32`. Many of the 117 controls cannot be checked from the outside, because they need a person to judge them or access to files on the host. If you ask for one of those, docksec refuses and lists the ones it can check. An empty result would look as if the control had passed.

The benchmark does not say how bad a violation is. The severities are this project's own, and `docksec benchmark show 4.10` prints the highest one a finding of that control can have. Look there before you choose a value for `--fail-on`: secrets are HIGH, so `--fail-on critical` ignores them.

The SARIF output includes CIS control IDs as tags for integration with compliance tools.

### Testing Your Understanding

Before moving to the architecture, make sure you can answer:

1. Why is `CAP_SYS_ADMIN` worse than `CAP_NET_RAW`? What specific attack does each enable?
2. If a container shares the host PID namespace but has no special capabilities, can it still be dangerous? How?
3. Why do we need both pattern matching and entropy analysis for secret detection? Give an example secret that each would catch.

If these questions feel unclear, re-read the relevant sections. The implementation will make more sense once these fundamentals click.

## Further Reading

**Essential:**
- CIS Docker Benchmark v1.6.0 (PDF) - the complete specification this project implements
- Linux Programmer's Manual capabilities(7) - authoritative capability documentation
- Docker Security Documentation - official Docker security best practices

**Deep dives:**
- "Understanding and Hardening Linux Containers" (NCC Group whitepaper, 2016) - container internals and escape techniques
- "An Empirical Analysis of the Docker Container Ecosystem on GitHub" (Cito et al., 2017) - data on how people really write Dockerfiles
- Kernel source: security/commoncap.c - how capability checks actually work in the kernel

**Historical context:**
- [Shocker](https://www.exploit-db.com/exploits/33808) (2014) - source code of the container breakout described above, with comments that explain it
- "Dirty COW" (CVE-2016-5195) - kernel vulnerability exploitable from containers
- runc vulnerability CVE-2019-5736 - container escape via malicious image
