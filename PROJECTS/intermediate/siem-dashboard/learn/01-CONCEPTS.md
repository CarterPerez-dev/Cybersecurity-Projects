<!-- ©AngelaMos | 2026 -->
<!-- 01-CONCEPTS.md -->

# Core Security Concepts

This document explains the security concepts you'll encounter while building this SIEM dashboard: why they matter, how the attacks behind them work, and what this project does about them.

## Log Normalization

### What It Is

Different security tools produce logs in completely different formats. A firewall log has fields like `action`, `protocol`, and `bytes_sent`. An IDS log has `signature_id`, `classification`, and `priority`. An authentication log has `auth_method`, `result`, and `failure_reason`. In their raw form you can't compare them.

Log normalization transforms all these formats into a common schema so you can query, correlate, and analyze them together. In this project, `normalize()` in `backend/app/engine/normalizer.py` takes raw events from seven source types and maps them to the fields of a `LogEvent` document. What most sources have in common, such as `source_ip`, `dest_ip`, `username`, and `event_type`, gets a field of its own. What only one kind of source knows goes into a `normalized` dict.

### Why It Matters

Without normalization, an analyst investigating a suspicious IP has to search each tool separately. With normalized data, a single pivot query finds every firewall connection, every login attempt, every DNS query, and every process start that came from that IP.

The 2013 Target breach shows what is at stake. According to a [Senate staff report](https://www.commerce.senate.gov/services/files/24d3c229-4f2f-405d-b8db-a3a67f183883), two separate tools pointed at the same server within a few days: Symantec antivirus around November 28, and FireEye on November 30. Target appears to have responded to neither. In one place and under one hostname, two independent warnings are much harder to dismiss than one warning in each of two consoles.

### How It Works

The normalizer uses a registry pattern. Each source type registers a normalizer function via a decorator:

```
Source Type    Normalizer Function         Extracted Fields
─────────────  ──────────────────────────  ─────────────────────────────────────
firewall       _normalize_firewall()       action, protocol, bytes_sent,
                                           bytes_received, rule_name
ids            _normalize_ids()            signature_id, signature_name,
                                           classification, priority
auth           _normalize_auth()           auth_method, result, failure_reason,
                                           service
endpoint       _normalize_endpoint()       process_name, process_id,
                                           parent_process, command_line,
                                           file_path
dns            _normalize_dns()            query, query_type, response,
                                           response_code
proxy          _normalize_proxy()          url, method, status_code, user_agent,
                                           content_type, bytes_transferred
generic        _normalize_generic()        message (fallback)
```

`normalize()` copies the common fields (addresses, ports, hostname, username, event type, MITRE labels), adds what the function for the source type extracts, and keeps the whole event under `raw`. An event from a source type nobody registered is stored as `generic` instead of being refused.

Detection rules aren't limited to these fields. `LogEvent.rule_fields()` puts everything the source sent into one flat dict, so a rule can group by a sensor name or a process name as easily as by an address.

### Common Pitfalls

**Mistake 1: Assuming all sources have the same fields**
```python
# Bad: raises KeyError for every event that isn't from a firewall
def bytes_out(event):
    return event["bytes_sent"]

# Good: a missing field is normal and has to be handled
def bytes_out(event):
    return event.get("bytes_sent") or 0
```

The normalizers in this project read every field with `raw.get(...)` and leave out what is missing, so `normalized` only contains what the source really said.

**Mistake 2: Losing the raw data**

Normalization is lossy by definition, and during an investigation you'll often need what the source originally sent. That's why the event is also kept in the `raw` field of `LogEvent`, under the names the source used. Two things differ from the request: fields that were null are dropped, and the time is written in UTC.

**Mistake 3: Trusting every clock**

Sources disagree about time. One sends its local time with an offset, one sends no offset at all, and one has a clock that is wrong. `LogIngestRequest.settle_timestamp()` in `backend/app/schemas/log_event.py` converts every time to UTC, and reads one without an offset as UTC.

That leaves the clocks that are ahead. `normalize()` treats an event from the future as happening now. A rule only counts events together that happened around the same time, so a failed login dated next year would never count with the other nine. The time the source claimed is still there under `raw`, so you can find out later whose clock is wrong.

**Mistake 4: Letting names from outside mean something**

A source picks the names of its fields, and some library in your system may already have plans for one of them. MongoEngine, which maps the documents of this project to classes, reads a dict with the key `_cls` as one of the application's own documents and looks for a class of that name. That's useful for data the application wrote itself. In an event from outside, it lets a stranger pick the class. One event with a `_cls` that doesn't exist would be enough to make every list that contains it fail, and sending an event doesn't even take an account.

That's why the dicts that hold what a source sent (`raw`, `normalized`, and `metadata`) are `JSONField`s from `backend/app/models/Base.py`, where `_cls` is a key like any other. The conditions of a rule use the same field. MongoDB's own driver has special names too, and all of them begin with `$`, so events and rules with such a name are refused. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) shows how it works.

## Event Correlation

### What It Is

Correlation is the process of connecting multiple individual events into a higher level detection. A single failed login is noise. Ten failed logins from the same IP within five minutes look like someone guessing passwords. The same failures followed by a successful login look like someone who guessed right.

This project implements three correlation strategies in `backend/app/engine/correlation.py`:

**Threshold** rules fire when the number of matching events in a group reaches a limit within a time window. Example: ten `login_failure` events from the same `source_ip` within 300 seconds.

**Sequence** rules fire when a list of steps happens in order within a window. Example: five `login_failure` events followed by a `login_success`, all from the same `source_ip`. A successful login followed by five failures doesn't count, because that's someone who mistyped a password later.

**Aggregation** rules fire when a field takes enough different values within a window. Example: one `source_ip` probes three different `dest_ip` values within 60 seconds. Probing the same host three times doesn't count.

### Why It Matters

Without correlation, a SIEM is just a log search engine. Correlation is what turns data into detections. The difference between a SIEM that generates useful alerts and one that drowns analysts in noise comes down to the quality of its correlation rules.

The SolarWinds campaign shows how little a single event can tell you. Starting in spring 2020, the attackers got in through a trojanized update of the Orion software, and FireEye made the campaign public in December. In between, they preferred legitimate credentials to malware, so most of their activity looked like ordinary logins. [FireEye's analysis](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor) suggests looking for one system that authenticates to many systems with many accounts, which is rare in normal operation. No single one of those logins stands out. The number of different accounts per source does, and counting different values per source is exactly what an aggregation rule is for.

### How It Works

The engine is a process of its own, started with `flask engine run`. It reads events from a Redis Stream and checks each one against every enabled rule:

```
        Redis Stream (siem:logs)
                   │
                   v
┌─────────────────────────────────────┐
│ CorrelationEngine.run()             │  reads via XREADGROUP
└──────────────────┬──────────────────┘
                   v
┌─────────────────────────────────────┐
│ process()                           │  loads the events from MongoDB,
│                                     │  acknowledges each one when done
└──────────────────┬──────────────────┘
                   v
┌─────────────────────────────────────┐
│ evaluate_rule(), once per rule      │  filter, group, sliding window
└──────┬───────────┬───────────┬──────┘
       v           v           v
   threshold    sequence   aggregation
       │           │           │
       └───────────┼───────────┘
                   │
     Fires? Yes: Alert.create_from_rule()
                   │
                   v
   MongoDB and Redis Stream (siem:alerts)
                   │
                   v
            SSE to the browser
```

Four ideas make this work.

**Groups.** Every rule names a field to group by, and the events of each value of that field are counted on their own. The bundled brute force rule groups by `source_ip`. That matters: the attacker in the bundled playbook tries 19 different usernames, once each. A rule that grouped by `username` would see 19 groups with one failure each and stay silent.

**Sliding windows.** A window is a stretch of `window_seconds` that ends with an event. When a new event comes in, the engine looks at every window that contains it, and the rule fires if it finds what it's looking for in one of them. The events for that are in the memory of the engine, which is why exactly one engine may run. With two, each would see only part of the events, and neither would reach a threshold.

That memory needs a limit, because anybody who can send events can invent new groups. The engine keeps at most 200,000 events (`CORRELATION_MAX_EVENTS`). When there are more, those of the groups that were quiet the longest go first. An attacker who takes all of these places can make the engine forget a slow attack. That is the price for an engine that never runs out of memory. An event takes one place for each rule that it matches, whatever time it claims to come from, and the ingest endpoint takes 600 events per minute from one address. So a flood takes many machines: about 17 that send nothing but failed logins, if the slow attack has ten minutes. With enough patience, one machine can do it too. In about six hours it can take nearly all places for a few addresses, with events that never raise an alert. After that it only has to send one event for each address now and then, and everybody else shares the few places that are left.

**Event time.** Windows and cooldowns go by the timestamp an event carries, never by the clock on the wall. A log shipper that was offline for a minute sends its events late, but they still land in the right place. So do the events of one that was offline for a day. The engine keeps the events of a group in the order in which they happened, and not only the newest ones, but those around every time that somebody is just reporting about. While one source reports about this minute, another can report about this morning, and ten failed logins from this morning still raise their alert.

There is a limit: a late event only counts together with what the engine still has. It keeps the events of two windows behind the time a source has got to. So a source that is at most one window behind the others counts as if it were on time. But if half of an attack was reported on time, and the other half comes an hour later, newer events may have pushed the first half out. The rule test finds such an attack too, because it replays the stored events in order, as if every one of them had arrived on time.

**Cooldown.** After a rule fires, it stays quiet for that group for `CORRELATION_COOLDOWN_SECONDS` (300 by default), counted from the newest event behind the alert. Without this, every further event of a running attack would raise the same alert again. Events from that time don't count. Neither do events from the 300 seconds before it that arrive after the alert, because a second source that saw the same attack may be a little late. An attack that is further away than that, in either direction, gets an alert of its own.

Events are acknowledged only after all rules have seen them. If the engine stops halfway through a batch, it gets the rest again after the restart, and an event that is delivered twice still counts once. What it doesn't get back are the events it had already counted. The windows start empty after a restart, and those of a single rule start over when you change its conditions.

### Common Attacks This Detects

The engine installs six rules into a new database (`backend/app/engine/default_rules.yml`):

1. **Brute Force (T1110.001)** - Threshold rule: ten `login_failure` events per `source_ip` within 300 seconds
2. **Brute Force that worked (T1110)** - Sequence rule: five `login_failure` events and then a `login_success` from the same `source_ip` within 600 seconds
3. **DNS Tunneling (T1048.003)** - Aggregation rule: five different TXT queries per `source_ip` within 300 seconds
4. **Port Scanning (T1046)** - Aggregation rule: `port_scan` events for three different `dest_ip` values per `source_ip` within 60 seconds
5. **C2 Traffic (T1071.001)** - Threshold rule: three `c2_communication` events per `source_ip` within 600 seconds
6. **Privilege Escalation (T1068)** - Threshold rule with a threshold of one: any `privilege_escalation` event, grouped by `hostname`

Lateral movement over SSH (T1021.004) has no bundled rule, although the brute force playbook contains it. The first challenge in [04-CHALLENGES.md](./04-CHALLENGES.md) is to write one.

### Defense Strategies

The correlation engine itself is a defense mechanism, but it's only as good as its rules. Start the `brute_force_lateral.yml` playbook to see two of them at work. It simulates 19 failed SSH logins, a successful one, and then lateral movement. The brute force rule fires at the tenth failure, and the sequence rule fires at the moment the login succeeds.

Then think about what the rules miss. An attacker who waits 40 seconds between two guesses never gets to ten failures within 300 seconds, so the brute force rule stays silent. A second rule with a longer window catches that attacker, but it also catches more people who just forgot their password. Every rule is a trade between the attacks it misses and the noise it makes. The rule test tells you about the noise before your analysts do.

## Severity Classification

### What It Is

Not all security events are equally urgent. A firewall allowing an outbound HTTPS connection is informational. An endpoint agent reporting ransomware is not. Severity classification assigns a priority level to each event so analysts can focus on what matters.

This project classifies events into five levels: `critical`, `high`, `medium`, `low`, and `info`. The classifier in `backend/app/engine/severity.py` matches the text of an event against regex patterns. A few event types whose name says nothing to a pattern have a severity of their own.

The severity of an event doesn't raise an alert. Only rules do that, and an alert gets its severity from the rule that fired.

### How It Works

The classifier joins the text fields (event type, message, signature name, classification, and command line) into one string and tries the regex patterns from critical down to low. The first match wins.

Critical patterns include `privilege.?escalat`, `ransomware`, and `c2.?beacon`. High patterns include `brute.?force`, `lateral.?movement`, and `reverse.?shell`. They're compiled with `re.IGNORECASE`, and `.?` allows any one character between the words or none, so "privilege escalation" and "privilege_escalation" both match.

Because the event type is part of the text, `login_failure` is `medium` and `reverse_shell` is `high` without any message. Three event types match no pattern although they matter, so they have a severity of their own:

```
EVENT_TYPE_SEVERITY: c2_communication  high
                     firewall_deny     medium
                     ids_alert         medium
```

That is the least such an event gets, and its text can only raise it. An `ids_alert` is `medium`, but with the signature "ET MALWARE Emotet checkin" it is `high`. The order matters here: a classifier that stopped at the event type would rate every IDS alert the same, whatever its signature says.

### Common Pitfalls

**Mistake 1: Classifying everything as high severity**

This leads to alert fatigue. If everything is critical, nothing is. The classifier in this project defaults to `info` for events that don't match any pattern, on the assumption that an unknown event without suspicious words is probably routine.

**Mistake 2: Mistaking keywords for understanding**

Patterns only find what somebody spelled out. The playbook event for `cat /etc/shadow` reads the password hashes of a Linux host, which is about as serious as it gets, and the classifier calls it `info` because none of its patterns match. A text filter knows words, and it doesn't know what a command does. That's why the severity of an event is a hint for sorting and the rules do the detecting.

## Authentication and Authorization Security

### What It Is

The SIEM itself needs to be secured. If an attacker gets into the SIEM, they can suppress alerts, change rules, and cover their tracks. This project implements JWT-based authentication with Argon2id password hashing and role-based access control.

### How It Works

The auth system in `backend/app/core/auth.py` uses `pwdlib`, which hashes passwords with Argon2id. Argon2 won the Password Hashing Competition in 2015. It is memory-hard: every single guess needs a fixed amount of memory (64 MiB with the parameters used here), which makes it expensive to try many guesses in parallel on a GPU. A fast hash like SHA-256 has no such cost.

A critical detail: `verify_password_timing_safe()` takes as long for a username that doesn't exist as for one that does. When a login uses an unknown username, the system still verifies the password against a dummy hash (`DUMMY_HASH`). This prevents timing attacks that find valid usernames by measuring response times.

```
Login attempt with a valid username:
  1. Look up user -> found
  2. Verify password against the stored hash -> one full Argon2id run
  3. Return the result

Login attempt with an unknown username:
  1. Look up user -> not found
  2. Verify password against DUMMY_HASH -> one full Argon2id run
  3. Return "Invalid username or password"
```

Without step 2, an attacker could tell "user doesn't exist" (fast) from "wrong password" (slow, because Argon2id is expensive on purpose).

### RBAC Model

Two roles: `analyst` (default) and `admin`. Admins can list users, change roles, and deactivate or delete accounts. The routes for this carry the decorator `@endpoint(roles = ADMIN)`.

The role is checked against the database and never against the token. On every request, the decorator loads the account that the token names, refuses it if the account is deactivated, and compares its current role. That way a deactivated or demoted user loses access with the next request, and not when the token expires.

`update_role()` in `backend/app/controllers/admin_ctrl.py` uses `User.count_admins()` to stop the last admin from giving up the role, and `_prevent_self_action()` stops admins from deactivating or deleting their own account.

## Real-Time Event Streaming

### What It Is

During an active incident, analysts need to see events as they happen. This project uses Redis Streams to pass events between processes and Server-Sent Events (SSE) to push updates to the browser.

### How It Works

When a log event is stored or an alert is created, a short summary of it is published to a Redis Stream via `XADD`. Every text in it is cut after 128 characters (`STREAM_TEXT_LENGTH`), so that both streams fit into the memory of Redis whatever a source sends. The correlation engine reads the log stream with `XREADGROUP` as a consumer group, which keeps track of what has been acknowledged. The SSE endpoints read the same streams with plain `XREAD`, because they only show what is happening and don't have to remember anything.

MongoDB always comes first. An event that is stored while Redis can't be reached, or has no memory left, is marked as waiting, and the engine publishes it later. The event itself is safe, and the rules get to see it late.

```
Event stored ───XADD───> Redis Stream (siem:logs)
                                 │
                 ┌───────────────┴───────────────┐
                 │                               │
            XREADGROUP                         XREAD
                 │                               │
         CorrelationEngine               stream_response()
                 │                               │
           Alert created                      Browser
                 │                        (open log viewer)
                 │
                 └───────XADD───> Redis Stream (siem:alerts)
                                         │
                                       XREAD
                                         │
                                 stream_response()
                                         │
                                      Browser
                                  (every open tab)
```

Four details are worth knowing:

**The token stays out of the URL.** Browsers have an API for SSE called `EventSource`, but it can't send an `Authorization` header. The usual workaround is to put the token into the address, and from there it ends up in access logs. This project reads the stream with `fetch` instead (`frontend/src/core/lib/sse.ts`), which can send headers like any other request.

**A reconnect continues where it stopped.** Every event has an ID. When the connection breaks, the client sends the last ID it saw in the `Last-Event-ID` header, and the server continues right after it.

**A stream doesn't last forever.** A session is only checked when a request begins, and a stream is one long request. So the server ends each stream after five minutes (`SSE_MAX_SECONDS`). The client reconnects at once, and a user who was deactivated in the meantime is turned away.

**A quiet stream and a broken one look different.** If Redis goes away, the server ends the stream and refuses new ones with status 503. The header then says "Connecting..." until the client, which asks again every three seconds, gets a stream. If the server kept the connection open instead, the page would say "Live" while alerts pass it by.

When nothing happens for two seconds, the server sends a comment line (`: keepalive`). It keeps proxies from closing a connection that looks idle, and it lets the server notice that a browser is gone, because writing to a closed connection fails. The nginx configs turn off buffering for the stream endpoints and set `proxy_read_timeout 3600s`.

## How These Concepts Relate

```
Raw Log Event
    │
    v
Normalization (common schema)
    │
    v
Severity Classification (priority label)
    │
    v
Persistence (MongoDB) + Publish (Redis Stream)
    │
    ├──> SSE to the browser (log viewer refreshes)
    │
    v
Correlation Engine (pattern matching across events)
    │
    v
Alert Generation
    │
    ├──> SSE to the browser (toast on every page)
    │
    v
Alert Lifecycle (new, acknowledged, investigating, resolved)
    │
    v
Forensic Investigation (matched events, pivot queries)
```

Each concept builds on the previous one. Without normalization, correlation can't compare events across sources. Without severity classification, analysts can't prioritize. Without streaming, response time suffers. Without correlation, nobody notices that ten boring events add up to an attack.

## Industry Standards and Frameworks

### OWASP

The OWASP Top 10 is about application security, but several categories of the 2025 edition apply to the SIEM itself:
- **A01:2025 Broken Access Control** - `@endpoint(roles = ADMIN)` guards every admin route and checks the role in the database. `_prevent_self_action()` blocks admins from deactivating or deleting their own accounts.
- **A04:2025 Cryptographic Failures** - Argon2id for password hashing, HS256 JWTs with configurable expiration. Production refuses to start with a `SECRET_KEY` that is shorter than 32 characters or still contains the placeholder `change-me`.
- **A07:2025 Authentication Failures** - Timing-safe password verification, a limit of 10 requests per minute on login, registration, and everything else that checks a password, and deactivation that takes effect at once.
- **A09:2025 Security Logging and Alerting Failures** - The reason SIEMs exist. The category covers missing logs, but also thresholds that aren't in place, alerts nobody reviews in time, and so many false positives that the important alert drowns.

### MITRE ATT&CK

The scenario playbooks map to MITRE techniques, by their names and numbers in ATT&CK v20.1:

- **T1110.001 (Brute Force: Password Guessing)** - `brute_force_lateral.yml` simulates 19 failed SSH logins, each with a different common username
- **T1021.004 (Remote Services: SSH)** - Lateral movement over SSH with keys found on the first compromised host
- **T1048.003 (Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol)** - `data_exfiltration.yml` simulates DNS tunneling with high-entropy TXT queries
- **T1059.001 (Command and Scripting Interpreter: PowerShell)** - `phishing_c2.yml` includes an encoded PowerShell download cradle
- **T1068 (Exploitation for Privilege Escalation)** - `privilege_escalation.yml` simulates compiling and running a kernel exploit
- **T1071.001 (Application Layer Protocol: Web Protocols)** - C2 beaconing over HTTPS in `phishing_c2.yml`
- **T1685.006 (Disable or Modify Tools: Clear Linux or Mac System Logs)** - `privilege_escalation.yml` empties `auth.log` and `syslog` after the exploit

MITRE revises the framework regularly, and a technique can get a new number. Much of what you'll read about clearing system logs still calls it T1070.002.

Correlation rules store `mitre_tactic` and `mitre_technique`, and an alert copies them from its rule, so the analyst sees at once what kind of behavior was detected.

### CWE

Common weakness enumerations relevant to what this project teaches:
- **CWE-778 (Insufficient Logging)** - The weakness a SIEM can't fix for you. It can only detect what your systems log.
- **CWE-223 (Omission of Security-relevant Information)** - The normalizer keeps the raw event next to the normalized fields, so nothing a source reported is thrown away.
- **CWE-779 (Logging of Excessive Data)** - The Redis Streams are capped at about 10,000 entries (`STREAM_MAXLEN`). The events in MongoDB are not: nothing deletes old ones, and one of the challenges is about that.
- **CWE-470 (Use of Externally-Controlled Input to Select Classes or Code)** - What would happen if the database library took a field named `_cls` in an event for the name of a class. `JSONField` prevents that.
- **CWE-307 (Improper Restriction of Excessive Authentication Attempts)** - Rate limiting on login, on registration, and on profile changes, which ask for the current password. Plus correlation rules for brute force against the systems you monitor.

## Real World Examples

### Case Study 1: Target Corporation Breach (2013)

Attackers stole the network credentials of Fazio Mechanical Services, a refrigeration contractor with access to Target's network, through emails with malware. From there they moved to the point of sale terminals and installed malware that read card data from memory. 40 million credit and debit card accounts were exposed.

Target had a tool that saw it. The [Senate staff report](https://www.commerce.senate.gov/services/files/24d3c229-4f2f-405d-b8db-a3a67f183883) cites press reports that FireEye raised urgent alerts each time the attackers installed their exfiltration malware, and that the security team didn't react. The report adds a possible reason: the alert had the generic name "malware.binary", and staff could have taken it for a false positive if the system was alarming often.

So the detection worked, and the alert may simply not have stood out. A badly tuned SIEM makes that problem worse. What helps is something you can practice with this project: few rules that fire rarely, alert titles that say what happened and to whom (`Successful login after brute force [203.0.113.42]`), and a status for every alert, so that one nobody has looked at stays visible as `new`.

### Case Study 2: DNS Tunneling by OilRig (APT34)

OilRig, also known as APT34, is a suspected Iranian group that has used DNS tunneling in one tool after another. [Unit 42 described five of them](https://unit42.paloaltonetworks.com/dns-tunneling-in-the-wild-overview-of-oilrigs-dns-tunneling/). The infected host encodes data into the subdomain of a DNS query, and the query travels through the normal resolvers to a nameserver the attackers control. The technique works because almost every network lets DNS out, often without looking at it.

The `data_exfiltration.yml` playbook simulates this technique. It sends TXT queries for subdomains like `4d5a90000300000004000000ffff0000b800.data.exfil-tunnel.tk`. Every query is different, because every query carries a new piece of data, and that's what gives the tunnel away. The bundled "DNS tunneling" rule counts different TXT queries per host. It would miss a tunnel that uses A or AAAA records, as most of the OilRig tools do.

### Case Study 3: The Emotet Delivery Chain

Emotet, the main malware of the group Proofpoint calls TA542, spread through large email campaigns. A typical infection went from an email to a Word document with macros, from the macro to a script that downloaded the malware, and from there to further payloads such as TrickBot. The `phishing_c2.yml` playbook reproduces a chain of this kind event by event, from the click on the phishing link to the C2 beacons.

This demonstrates why sequence correlation matters. Any individual event in the chain could be benign. Opening a spreadsheet is normal. Running PowerShell is normal. Outbound HTTPS is normal. A spreadsheet that starts a process, followed by PowerShell, followed by C2 traffic, all from the same machine, is not. The bundled rules catch this playbook only at the third beacon. This sequence rule fires at the first one:

```json
{
  "steps": [
    { "event_filter": { "process_name": "EXCEL.EXE" } },
    { "event_filter": { "parent_process": "EXCEL.EXE" } },
    { "event_filter": { "process_name": "powershell.exe" } },
    { "event_filter": { "event_type": "c2_communication" } }
  ],
  "window_seconds": 600,
  "group_by": "source_ip"
}
```

To try it, open **Rules**, create a sequence rule with these conditions, wait 30 seconds until the engine has loaded it, and start the playbook.

## Testing Your Understanding

Before moving to the architecture, make sure you can answer:

1. Why does the normalizer preserve the raw event data in addition to normalized fields? What investigation scenario would require the raw data?
2. What's the difference between a threshold rule and an aggregation rule? Give an example attack that each would detect but the other wouldn't.
3. Why does `verify_password_timing_safe()` hash against a dummy value when the user doesn't exist? What information leak does this prevent?
4. An attacker sends one failed login per second for ten minutes. With the bundled brute force rule and a cooldown of 300 seconds, how many alerts does that raise, and when?
5. Why may only one engine run, while there can be any number of web workers?
6. Why does the server end a healthy event stream after five minutes? What could a deactivated user do if it didn't?

If these questions feel unclear, re-read the relevant sections. The implementation details will make more sense once these fundamentals click.

## Further Reading

**Essential:**
- [MITRE ATT&CK Framework](https://attack.mitre.org/) - The taxonomy this project's scenarios and rules are built around. Start with the "Enterprise" matrix.
- [Redis Streams documentation](https://redis.io/docs/latest/develop/data-types/streams/) - Understanding XADD, XREADGROUP, consumer groups, and acknowledgment is critical for understanding the streaming layer.

**Deep dives:**
- [Sigma Rules](https://github.com/SigmaHQ/sigma) - An open standard for SIEM detection rules. Challenge 10 in the challenges doc is about importing them.
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) - Why Argon2id is preferred over bcrypt, and the recommended parameters.

**Historical context:**
- Mandiant's [APT1 report](https://cloud.google.com/blog/topics/threat-intelligence/mandiant-exposes-apt1-chinas-cyber-espionage-units/) (2013) - A detailed public account of a years-long espionage campaign, and a great example of the kind of investigation workflow a SIEM enables.
- [NIST SP 800-92](https://csrc.nist.gov/pubs/sp/800/92/final) (Guide to Computer Security Log Management, 2006) - The foundational document on why and how to collect, store, and analyze security logs.
