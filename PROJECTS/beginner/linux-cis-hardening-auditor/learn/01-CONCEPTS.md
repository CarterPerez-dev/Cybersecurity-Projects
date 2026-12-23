<!-- © AngelaMos | 2026 | 01-CONCEPTS.md -->

# Core Security Concepts

This document covers the security fundamentals behind CIS benchmarks, system hardening, and compliance auditing. By the end you should understand why each of the six audit sections exists, what real attacks they prevent, and how the controls map to compliance frameworks you will encounter in production environments. Read time is roughly 20-25 minutes.

---

## CIS Benchmarks

### What They Are

The Center for Internet Security (CIS) publishes hardening guides called benchmarks for operating systems, cloud platforms, databases, and applications. Each benchmark is a PDF document containing hundreds of prescriptive controls, organized into sections, with a title, a rationale, an audit procedure, and a remediation command for every single one.

This project checks 109 controls in six sections. All but six of them match a recommendation in the **CIS Debian Linux 12 Benchmark v1.1.0**. The benchmark is larger. It has about 300 recommendations in seven sections ([list in ComplianceAsCode](https://github.com/ComplianceAsCode/content/blob/master/controls/cis_debian12.yml)), so a report from this tool covers a part of it. Each control is either Level 1 (should be applied to every system) or Level 2 (for high-security environments where the hardening may break some functionality). Each control is also scored (counts toward a compliance percentage) or unscored (advisory only).

The benchmark does not invent new security ideas. It codifies the lessons that security teams learned from decades of breaches, incident response, and penetration testing. When it says "disable IP forwarding," the reason is that a compromised host that forwards packets connects network segments that were meant to be separate.

### Two Sets of Numbers

The control IDs in this project are its own. The same number can mean something else in the benchmark, so every report shows the CIS number next to the ID:

| cisaudit | CIS v1.1.0 | What it asks for | What the ID means in the benchmark |
|----------|------------|------------------|------------------------------------|
| 4.2.1 | 6.1.3.1 | rsyslog is installed | ufw is installed |
| 5.2.1 | 5.1.1 | Permissions on `sshd_config` | sudo is installed |
| 5.2.8 | 5.1.20 | SSH root login is disabled | There is no 5.2.8 |

The table `CTRL_CIS_ID` in `registry_data.sh` holds the CIS number for each control, or `none` if the benchmark does not ask for the same thing. Control 5.2.5, for example, looks only at X11 forwarding. Recommendation 5.1.8 asks for `DisableForwarding`, which turns off TCP and agent forwarding as well, so passing 5.2.5 is not enough for it. Use the CIS number when you talk to an auditor.

### How Levels Work

**Level 1** controls are the baseline. They are intended to be applied to every system without breaking standard functionality. Examples: disable unused filesystems, set noexec on /tmp, disable SSH root login. What the machine is there for still comes first. A web server keeps its HTTP server although 2.2.9 asks for its removal, and it needs a firewall rule for its ports before 3.3.2 drops everything else. Write such exceptions down, so that the next audit does not have to explain them again.

**Level 2** controls provide deeper hardening but may restrict functionality. Disabling the squashfs filesystem (control 1.1.6) is Level 2 because it breaks snap packages on Ubuntu. Disabling vfat (control 1.1.8) is Level 2 because UEFI systems need vfat for the EFI System Partition. An organization running containers might skip squashfs restrictions. A bare-metal server with legacy BIOS can safely disable vfat.

Level 2 builds on Level 1. A system audited at Level 2 has to meet both sets, so `cisaudit -l 2` checks the Level 1 controls as well.

The level distinction matters in practice. A compliance audit that demands "CIS Level 1" is achievable for nearly every Linux deployment. An audit that demands "CIS Level 2" requires careful evaluation of which controls are safe to apply in your specific environment.

### Scored vs. Unscored

Scored controls count toward the compliance percentage. If you have 80 scored controls and pass 64 of them, your score is 80%. Unscored controls are checked and reported, but do not affect the score. They are typically controls where the correct configuration depends on the organization's context (like which syslog destination to send logs to).

Five controls are unscored: 1.3.1, 1.3.2, 2.2.3, 3.4.1, and 4.2.4. The flag is this project's own. The benchmark labels its recommendations Automated or Manual instead.

The scoring engine in `engine.sh` counts only PASS and FAIL results. WARN means that somebody has to look at the setting, and SKIP means that the check could not run. Neither says whether the system complies, so neither changes the score.

---

## System Hardening

### What It Is

System hardening is the process of reducing a system's attack surface by disabling unnecessary features, restricting permissions, and configuring security controls. A freshly installed operating system is designed for broad compatibility, not security. It ships with dozens of kernel modules loaded, services enabled, and permissive default configurations because the vendor does not know your use case.

Hardening is the opposite of that. You start with the defaults and methodically lock down everything that is not required for the system's specific role.

### Why It Matters

The 2017 Equifax breach began with CVE-2017-5638, a vulnerability in Apache Struts that had not been patched. It ended with the personal data of 148 million people, because nothing behind the web application stopped the attackers. They could read a file with unencrypted usernames and passwords, those opened 48 databases that the application had no need for, and the device that should have watched the traffic had seen nothing for 19 months. The first case study below goes through it.

Hardening does not remove a vulnerability like the one in Struts. It decides what an attacker gets out of it: which files the compromised process can read and change, which hosts it can reach, and whether anybody notices.

The point of hardening is not to make a system invulnerable. It is to make the gap between initial compromise and full breach as wide as possible.

### Defense in Depth

Defense in depth means that no single control has to stop every attack. The six sections of this audit work as six layers, and an attacker has to get past several independent defenses.

```
Layer 6: System Maintenance (file permissions, user accounts)
    ↑ prevents privilege escalation via misconfigurations
Layer 5: Access Controls (cron, SSH, passwords, PAM)
    ↑ restricts who can authenticate and how
Layer 4: Logging and Auditing (auditd, rsyslog)
    ↑ ensures attacks leave evidence
Layer 3: Network Configuration (sysctl, firewall, protocols)
    ↑ limits lateral movement and network attacks
Layer 2: Services (remove unnecessary daemons)
    ↑ reduces attack surface
Layer 1: Initial Setup (filesystems, bootloader, kernel)
    ↑ hardens the foundation
```

An attacker who compromises a web application on a hardened system faces all six layers. A program they drop in /tmp does not start directly (Layer 1). There is no forgotten DHCP or NFS service to attack next (Layer 2). The host does not route their traffic into other networks (Layer 3). Changes to accounts and permissions leave a record in the audit log (Layer 4). They cannot SSH as root (Layer 5). They cannot find a second account with UID 0 (Layer 6).

---

## Section 1: Initial Setup

### Filesystem Hardening

Controls 1.1.1 through 1.1.8 disable kernel modules for filesystems that servers should never need to mount. cramfs, freevxfs, jffs2, hfs, hfsplus, squashfs, udf, and vfat are all filesystems designed for embedded systems, Apple hardware, optical media, or removable devices. A production Linux server has no reason to mount HFS volumes from a Mac.

The risk is not theoretical. [CVE-2012-2319](https://nvd.nist.gov/vuln/detail/CVE-2012-2319) let a local user gain privileges with a crafted HFS+ filesystem. [CVE-2013-1773](https://nvd.nist.gov/vuln/detail/CVE-2013-1773) did the same through a write to a VFAT filesystem that was mounted with the `utf8` option. The kernel loads a filesystem module when something mounts that filesystem, and many desktops mount a USB stick as soon as it is plugged in. A module that cannot be loaded that way keeps its code out of the kernel.

The check function `_check_module_disabled` in `00_shared.sh` first looks for the module in `/proc/modules`. A module that is already loaded fails, because modprobe settings only affect later load requests. Otherwise the check looks in `/etc/modprobe.d/` for one of two directives. `install [module] /bin/true` makes modprobe run `/bin/true` instead of loading the module. `blacklist [module]` stops automatic loading, but `modprobe [module]` still works, which is why the printed fix writes both.

Controls 1.2.1 through 1.2.4 ensure that /tmp is a separate partition with `noexec`, `nosuid`, and `nodev` mount options. The /tmp directory is world-writable, which makes it a natural place for an attacker to drop payloads after gaining initial access. Each option takes away one use of it:

- `noexec`: the kernel does not start programs from /tmp. This does not stop an interpreter from reading a script there, so `sh /tmp/payload.sh` still runs. It is an obstacle, not a wall.
- `nosuid`: the setuid and setgid bits of files in /tmp have no effect, so a setuid binary placed there gives nobody extra privileges.
- `nodev`: a device node in /tmp cannot be opened. Creating one is still possible, but it gives no access to the device.

On a live system these checks read the mount table in `/proc/mounts`, not `/etc/fstab`. A /tmp that systemd mounts counts even though fstab does not list it, and an fstab entry that is not mounted does not count. A test root without a mount table is judged by its fstab.

### Bootloader Protection

Controls 1.4.1 through 1.4.3 protect the boot process. Without a bootloader password (1.4.1), anyone with physical or console access can edit the kernel command line in the GRUB menu. Two edits lead to a root shell, and they need different defenses:

- `single` or `systemd.unit=rescue.target` boots into single-user mode. Control 1.4.3 verifies that this mode starts `sulogin`, which asks for the root password.
- `init=/bin/bash` makes the kernel start a shell instead of systemd. No service runs, so `sulogin` never gets the chance to ask. Only the GRUB password stops this edit.

A GRUB password does not help against somebody who boots from their own USB stick or takes the disk out. That takes disk encryption, which cisaudit does not check.

GRUB protects its menu only when `superusers` names a user, and that user can log in only with a `password` or `password_pbkdf2` line, so 1.4.1 looks for both in `grub.cfg`. On a systemd host, 1.4.3 reads the start commands of `rescue.service` and `emergency.service` together with their drop-in files, because a drop-in can replace `sulogin` with a plain shell.

### Kernel Hardening

ASLR (Address Space Layout Randomization, control 1.5.1) randomizes the memory addresses used by system libraries, the stack, and the heap. Without ASLR (`kernel.randomize_va_space = 0`), an attacker who finds a buffer overflow vulnerability can predict exactly where their shellcode will land in memory. With full ASLR (`kernel.randomize_va_space = 2`), they have to guess. By default, Debian's x86-64 kernel picks the start of the area for shared libraries from 2^28 positions, about 268 million. The value 1 does not randomize the heap, which is why the control asks for 2.

Core dump restriction (control 1.5.2) prevents programs from writing their memory contents to disk when they crash. Core dumps can contain passwords, encryption keys, and other sensitive data that was in memory at the time of the crash.

---

## Section 2: Services

### Attack Surface Reduction

Every running service is a potential entry point. Section 2 has 18 controls. 17 of them look for services that should not be installed on a hardened server unless there is an explicit business requirement, and one checks that the mail server only listens locally. The philosophy is simple: if you do not need it, remove it.

The services checked include:

- **xinetd and openbsd-inetd** (2.1.1, 2.1.2): Legacy super-daemons that listen for connections and spawn other services. These are relics from the 1990s when memory was expensive and running a separate daemon for each service was wasteful. Modern systems use systemd socket activation.

- **X Window System** (2.2.1): A graphical display server has no place on a headless server. In X11, every program connected to the display can take screenshots and read the keyboard input of the others, which is what an attacker who collects passwords wants.

- **LDAP, NFS, DNS, FTP, Samba** (2.2.5 through 2.2.8, 2.2.11): Each is a complex network service with a long history of vulnerabilities. [CVE-2017-7494](https://nvd.nist.gov/vuln/detail/CVE-2017-7494) let anyone who could write to a Samba share upload a library there and make the server load and run it. A machine that shares no files has no reason to carry that risk.

- **MTA local-only configuration** (2.2.15): Mail transfer agents like Postfix default to listening on all interfaces. Control 2.2.15 verifies that the MTA only listens on loopback: `inet_interfaces = loopback-only` for Postfix, or only loopback addresses in `dc_local_interfaces` for Exim, where an empty list means every interface. A machine that only sends its own mail does not have to accept connections from other hosts.

---

## Section 3: Network Configuration

### Kernel Network Parameters

The Linux kernel exposes tunable network parameters through `/proc/sys/net/` and `sysctl`. Controls 3.1.1 through 3.2.6 verify that these parameters are set to secure values.

**IP forwarding** (3.1.1): `net.ipv4.ip_forward` controls whether the kernel routes packets between network interfaces. On a server with two NICs, enabled forwarding turns that server into a router. An attacker who compromises such a server can pivot traffic between network segments, bypassing network segmentation controls. Unless the server is explicitly a router or VPN gateway, this must be disabled. IPv6 has its own switch, `net.ipv6.conf.all.forwarding`, and the check reads both.

**ICMP redirects** (3.1.2, 3.1.4): ICMP redirect messages tell a host to use a different gateway for a specific destination. An attacker on the local network can send forged ICMP redirects to reroute a victim's traffic through an attacker-controlled machine, enabling man-in-the-middle attacks. With `accept_redirects` at 0 the host ignores these messages. With `send_redirects` at 0 it does not send any, which only a router has a reason to do.

**Source routing** (3.1.3): Source-routed packets allow the sender to specify the exact path through the network. This bypasses routing policies and firewall rules because the attacker dictates which routers the packet traverses. Modern networks should never accept source-routed packets.

**Reverse path filtering** (3.2.4): `rp_filter` causes the kernel to verify that incoming packets on an interface could legitimately arrive on that interface based on the routing table. This stops IP spoofing attacks where an attacker sends packets with a forged source address.

**TCP SYN cookies** (3.2.5): `tcp_syncookies` defends against SYN flood denial-of-service attacks. Without SYN cookies, an attacker who sends millions of SYN packets can exhaust the server's connection table, preventing legitimate clients from connecting. With SYN cookies enabled, the kernel uses a cryptographic technique to validate connection attempts without allocating resources until the handshake completes.

**Router advertisements** (3.2.6): An IPv6 host can take its address and default gateway from router advertisements. Any machine on the local network can send one and name itself as the gateway. A server with a static configuration does not need them, so `accept_ra` should be 0.

**One value per interface**: Several of these parameters exist once per interface, next to an `all` and a `default` entry. `default` is the starting value for interfaces created later. `all` is not a master switch. How the kernel combines it with an interface's own value depends on the parameter:

| Parameter | When it is active on an interface |
|-----------|-----------------------------------|
| `send_redirects` | `all` or the interface is 1 |
| `accept_redirects` (IPv4) | `all` or the interface is 1. If the interface forwards packets, both must be 1 |
| `accept_redirects` (IPv6), `accept_ra` | The interface is 1, whatever `all` says |
| `accept_source_route` | Both `all` and the interface are 1 |
| `rp_filter` | The higher value applies, so 2 (loose) on an interface beats 1 (strict) in `all` |

This is why setting only `all` to 0 can leave an existing interface open. Where an interface can override `all`, the checks read every interface, and the evidence names the ones that fail.

### Firewall Configuration

Controls 3.3.1 through 3.3.5 verify that iptables is installed, that the default policies for INPUT, FORWARD, and OUTPUT chains are DROP or REJECT, and that every TCP or UDP port other hosts can reach is named by an iptables rule for the same protocol. A service that listens only on loopback needs no rule. IPv6 rules (ip6tables) are not checked.

A default-deny firewall policy means that any traffic not explicitly allowed is dropped. This is the opposite of the default-accept policy that most distributions ship with. Default-deny catches the cases where a developer starts a service on an unexpected port, a dependency opens a debug listener, or a misconfiguration exposes an internal service to the network.

### Uncommon Protocol Modules

Controls 3.4.2 through 3.4.5 disable DCCP, SCTP, RDS, and TIPC kernel modules. These are specialized transport protocols that most servers never use. Code that few people use is also code that few people test. [CVE-2017-6074](https://nvd.nist.gov/vuln/detail/CVE-2017-6074), a double free in DCCP, let any local user become root. Disabling the module is the simplest mitigation.

---

## Section 4: Logging and Auditing

### Why Logging Matters

Without logging, a breach is invisible. Attackers already have time on their side: the median dwell time (the gap between initial compromise and detection) was 10 days in 2023, down from 16 days in 2022, according to Mandiant's [M-Trends 2024](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2024). Whoever investigates afterwards depends on what was recorded in those days.

Logs also need a reader. In the 2013 Target breach, the company's FireEye system raised urgent alerts each time the attackers installed their malware, but according to press reports collected by the [US Senate Commerce Committee](https://www.commerce.senate.gov/services/files/24d3c229-4f2f-405d-b8db-a3a67f183883), the security team did not react to them.

### auditd

Controls 4.1.1 through 4.1.14 verify that the Linux audit framework (`auditd`) is installed, enabled, configured to start at boot, and has rules covering security-critical system calls and files.

The audit framework operates at the kernel level. When configured with rules, it generates log entries every time a process calls specific system calls or modifies specific files. The audit rules in this project check for:

- **Time changes** (4.1.5): `adjtimex`, `settimeofday`, `clock_settime`. Attackers modify system time to make their activity appear to have occurred during a maintenance window or to invalidate time-based authentication tokens.
- **User/group changes** (4.1.6): Modifications to `/etc/passwd`, `/etc/shadow`, `/etc/group`. Any unauthorized changes to these files indicate account creation, privilege escalation, or persistence.
- **Network environment changes** (4.1.7): `sethostname`, `setdomainname`, modifications to `/etc/hosts`. Changing the hostname or DNS configuration can be part of a man-in-the-middle attack or C2 redirection.
- **DAC permission changes** (4.1.11): `chmod`, `chown`, `fchmod`, `setxattr`. These system calls modify file access controls. Attackers use them to make sensitive files readable or to set the setuid bit for privilege escalation.
- **Unauthorized access attempts** (4.1.12): Failed file access attempts that return EACCES or EPERM. A pattern of denied access attempts is a strong indicator of an attacker probing the filesystem for sensitive files.

A rule counts only when it makes auditd record something: a `-w` watch or an `-a always,exit` rule. Comments and `never` rules do not count.

### rsyslog

Controls 4.2.1 through 4.2.4 verify that rsyslog is installed, enabled, configured with a restrictive file creation mode (0640 or stricter), and has logging rules defined. The mode needs its leading zero: rsyslog rejects `$FileCreateMode 640` and keeps its default of 0644. rsyslog captures application and system messages that auditd does not cover: authentication events, service start/stop, kernel messages, and application logs.

---

## Section 5: Access, Authentication and Authorization

### Cron Security

Controls 5.1.1 through 5.1.4 verify that cron is enabled and running and that cron-related files and directories have restrictive permissions. An attacker who can write to `/etc/cron.daily/` can install a persistence mechanism that executes every day as root. Restricting cron directories to mode 700 owned by root:root prevents non-root users from planting cron jobs.

### SSH Hardening

Controls 5.2.1 through 5.2.14 cover SSH configuration. SSH is the primary remote access vector for Linux servers, and its configuration directly determines whether the server is accessible to attackers.

The checks judge the settings sshd ends up with, which are not always the ones you see in `sshd_config`. sshd keeps the first value it reads for a keyword, and it reads an `Include` file at the place of the `Include` line. Debian puts that line at the top, so a file in `/etc/ssh/sshd_config.d/` wins over `sshd_config`. A `Match` block applies only to the connections it matches. On a live system the checks ask sshd itself with `sshd -T`. Where that cannot run, `_parse_sshd_config` in `05_access.sh` applies the same rules.

**Root login** (5.2.8): `PermitRootLogin no` forces administrators to log in with a named account and then escalate to root with `sudo`. This creates an audit trail of who performed which actions. When several administrators log in as root, the logs cannot show which of them executed a command.

**Weak cryptography** (5.2.11 through 5.2.13): These controls look for algorithms that should no longer be offered:

- Ciphers in CBC mode, because an attacker on the network can recover some plaintext from the way older SSH servers reported errors ([CVE-2008-5161](https://nvd.nist.gov/vuln/detail/CVE-2008-5161)), and RC4 (`arcfour`).
- MACs based on MD5 and MACs with a short tag. MD5 is broken for signatures. [RFC 6151](https://www.rfc-editor.org/rfc/rfc6151) sees no practical attack on HMAC-MD5, but advises against it in new protocols.
- Key exchange with SHA-1. `diffie-hellman-group1-sha1` also uses a single 1024-bit group for everybody, which [OpenSSH](https://www.openssh.com/legacy.html) calls "within theoretical range of the so-called Logjam attack": whoever does the expensive computation for that group once can then break many connections.

Of all these, the sshd in Debian 12 offers only two on its own, the MACs `umac-64@openssh.com` and `umac-64-etm@openssh.com`. The others come back when somebody adds them for an old client. A list that starts with `+` or `^` is added to the one built into sshd, so `Ciphers +aes128-cbc` enables a weak cipher too.

**MaxAuthTries** (5.2.6): sshd closes a connection after this many failed attempts and logs further failures once half of them are used up. The default is 6, and the control asks for 4 or less. An attacker can open a new connection right away, so this slows guessing down and makes it visible, but does not stop it. Logging in with keys and turning password logins off does.

**LoginGraceTime** (5.2.14): The time a client has to log in, 120 seconds by default. sshd accepts only a limited number of connections that have not logged in yet (`MaxStartups`), so somebody who holds many of them open can keep others out. A shorter time frees them sooner. A value of 0 removes the limit, so the check accepts 1 to 60 seconds. sshd also understands units: `1m` is 60 seconds.

### Password Policies

Controls 5.3.1 and 5.4.1 through 5.4.3 check PAM password quality modules and login.defs settings. `PASS_MAX_DAYS` forces password rotation. `PASS_MIN_DAYS` prevents users from immediately cycling back to their old password. `PASS_WARN_AGE` gives users advance notice of expiration. Nothing else may follow the number on its line. With `PASS_MAX_DAYS 365 # one year`, useradd finds no valid number and creates accounts whose password never expires.

Control 5.5.1 verifies account lockout. Without `pam_faillock` or `pam_tally2`, an attacker can attempt unlimited password guesses against a local account through PAM without any lockout mechanism.

PAM runs the modules in a file from top to bottom, so 5.3.1 and 5.5.1 check their order too. A quality module has to come before `pam_unix`, which saves the new password. `pam_faillock` is normally called twice in `common-auth`. With `preauth`, before `pam_unix`, it turns away an account that is already locked. With `authfail`, after `pam_unix`, it records a wrong password.

---

## Section 6: System Maintenance

### File Permissions

Controls 6.1.1 through 6.1.5 verify that critical system files have correct ownership and permissions:

- `/etc/passwd` should be 644 root:root (readable by all, writable only by root)
- `/etc/shadow` should be 640 root:shadow (only root and the shadow group can read password hashes)
- `/etc/group` should be 644 root:root
- `/etc/gshadow` should be 640 root:shadow

A stricter mode passes too. Stricter means that the file grants no permission bit that the expected mode lacks, not that the number is smaller: 604 is less than 640, but it lets every user read the file, so it fails. `mode_exceeds` in `utils.sh` compares the bits.

If `/etc/shadow` were world-readable, any user on the system could copy the password hashes and guess passwords offline with tools like hashcat, where no lockout stops them. Debian 12 hashes passwords with yescrypt, which makes each guess slow on purpose. That protects a long random password, but not one that is in every word list.

### Account Integrity

Controls 6.2.1 through 6.2.5 check for duplicate UIDs, duplicate GIDs, duplicate usernames, UID 0 accounts other than root, and legacy "+" entries in passwd/shadow/group files.

**UID 0 accounts** (6.2.4): Any account with UID 0 has full root privileges regardless of its name. A common persistence technique is to create an innocent-looking account like "sysadmin" or "backup" with UID 0. Control 6.2.4 catches this by verifying that only "root" has UID 0.

**Legacy + entries** (6.2.5): The "+" prefix in passwd/shadow/group files is a relic of NIS (Network Information Service). A line starting with "+" in /etc/passwd tells the system to include entries from a remote NIS server. If NIS is not in use, a "+" entry can introduce unexpected accounts or, in some configurations, create a passwordless root-equivalent account.

---

## How These Concepts Relate

```
CIS Debian Linux 12 Benchmark v1.1.0
    ↓ a part of it is covered by
cisaudit (109 controls)
    ↓ organized into
6 Sections (defense in depth layers)
    ↓ each control has
Level (1 = baseline, 2 = advanced)
    ↓ and produces
Results (PASS / FAIL / WARN / SKIP)
    ↓ of which PASS and FAIL of scored controls make up
Compliance Score (percentage)
    ↓ which is evidence for
Regulatory Frameworks (NIST 800-53, PCI DSS, SOC 2)
```

---

## Industry Standards and Frameworks

### NIST 800-53

The controls belong to these NIST 800-53 control families:
- **AC (Access Control)**: SSH access and root login, file and cron permissions, account lockout
- **AU (Audit and Accountability)**: auditd configuration, audit rules, rsyslog
- **CM (Configuration Management)**: Kernel parameters, disabled services and protocols, mount options
- **IA (Identification and Authentication)**: Password quality and aging, unique user IDs
- **SC (System and Communications Protection)**: Firewall policies, IP forwarding, SSH algorithms

### PCI DSS

Requirement 2 of PCI DSS v4.0.1 is "Apply Secure Configurations to All System Components". Two parts of it are close to what this project does:

- 2.2.1 asks for configuration standards that are "consistent with industry-accepted system hardening standards or vendor hardening recommendations", and its guidance names CIS as one source for them.
- 2.2.4 says that "only necessary services, protocols, daemons, and functions are enabled", which is what Section 2 checks.

The requirement is to have a standard of your own and to apply it. A report from this tool can show that a system follows it, but does not replace it.

### MITRE ATT&CK

The controls in this project map to ATT&CK mitigations:
- **M1042 (Disable or Remove Feature or Program)**: Disabling unused filesystems, services, and protocols (1.1.x, Section 2, 3.4.x)
- **M1037 (Filter Network Traffic)**: Firewall configuration (3.3.x)
- **M1047 (Audit)**: auditd and rsyslog (Section 4)
- **M1022 (Restrict File and Directory Permissions)**: Permissions on cron, SSH, and account files (5.1.x, 5.2.1, 6.1.x)
- **M1027 (Password Policies)** and **M1036 (Account Use Policies)**: Password quality and aging (5.3.1, 5.4.x), account lockout (5.5.1)
- **M1026 (Privileged Account Management)**: No root login over SSH, no second account with UID 0 (5.2.8, 6.2.4)

---

## Real World Examples

### Case Study 1: The Equifax Breach (2017)

The [report of the House Oversight Committee](https://oversight.house.gov/wp-content/uploads/2018/12/Equifax-Report.pdf) describes the breach step by step:

1. On May 13, 2017, attackers used [CVE-2017-5638](https://nvd.nist.gov/vuln/detail/CVE-2017-5638) in Apache Struts to get into a web application for consumer disputes. The patch had been available since March 7.
2. They used about 30 web shells on its servers. File integrity monitoring could have found them, but was not enabled there.
3. They found unencrypted usernames and passwords in a configuration file on a file share that the servers could reach.
4. The application needed three databases. The network let it connect to many more, and the stolen passwords opened 48 of them.
5. The data left the network unseen, because the certificate of the device that inspected this traffic had expired 19 months earlier. When it was replaced on July 29, Equifax noticed the suspicious traffic immediately.

Each step after the first one worked because of a safeguard that was missing or had silently stopped working. cisaudit checks none of these five points. It applies the same idea to the settings of a single host, and the expired certificate shows why it should run on a schedule: when every run is compared with a baseline, a setting that is no longer in place shows up as a regression.

### Case Study 2: The SolarWinds SUNBURST Attack (2020)

The SUNBURST backdoor reached its victims inside regular updates of SolarWinds Orion, so patching on time did not help. The backdoor then had to contact its operators over the internet.

A US senator asked CISA whether a firewall that blocked outgoing connections from the Orion servers would have stopped it. [CISA's answer](https://www.route-fifty.com/media/ps360/GIG/EDIT_SHARED/DOCUMENTS/2021/June/Wyden_Response_SIGNED.pdf): such a firewall "would have neutralized the malware", and victims with this configuration had blocked the connections and seen no further exploitation. It added that this does not work against every kind of intrusion and is not feasible for everyone.

Control 3.3.4 asks for the same thing on a single host: a default policy of DROP for outgoing traffic. The fix that cisaudit prints also adds a rule that allows new connections to anywhere, so that the machine keeps working. The control passes with that rule, but the protection only starts when you replace it with rules for the destinations the machine needs.

---

## Testing Your Understanding

Before moving to the architecture, make sure you can answer:

1. Why does the CIS benchmark distinguish between Level 1 and Level 2 controls? Give an example where applying a Level 2 control would break functionality.
2. An attacker has compromised a web application and can write files to /tmp. Explain which three mount options would limit what they can do with /tmp, how each one works, and what `noexec` does not stop.
3. Why is `kernel.randomize_va_space = 1` (partial ASLR) insufficient while `2` (full ASLR) is required by the CIS benchmark?
4. A SOC analyst finds that `net.ipv4.conf.all.accept_redirects = 1` on a production server. Describe the specific attack this enables.

---

## Further Reading

**Essential:**
- [CIS Debian Linux Benchmarks](https://www.cisecurity.org/benchmark/debian_linux) - Download page for the benchmark that the CIS numbers in this project refer to
- [NIST 800-123: Guide to General Server Security](https://csrc.nist.gov/publications/detail/sp/800-123/final) - The foundational document on server hardening

**Deep dives:**
- [audit.rules(7)](https://manpages.debian.org/bookworm/auditd/audit.rules.7.en.html) - The syntax of the audit rules that Section 4 looks for
- [sshd_config(5)](https://man.openbsd.org/sshd_config) - Every SSH setting with its default value
- [OpenSSH Hardening Guide](https://www.ssh-audit.com/hardening_guides.html) - Which ciphers, MACs, and key exchange algorithms to allow

**Historical context:**
- [Mandiant M-Trends](https://cloud.google.com/security/resources/m-trends) - Annual report on attacker dwell times and techniques
