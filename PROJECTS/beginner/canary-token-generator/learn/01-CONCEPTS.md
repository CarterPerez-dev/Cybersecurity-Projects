<!-- © AngelaMos | 2026 | 01-CONCEPTS.md -->

# Honeytoken Concepts

This document covers the security theory behind canary tokens — what they are, why they work, how they fit into the broader deception-defense playbook, and how each of the seven token types in this project maps to attacker behaviour we see in real incident reports. Read time is roughly 20-25 minutes.

---

## Deception-Based Defense

### The Core Idea

The standard mental model for defense is a perimeter: walls, gates, guards. Stop the attacker at the edge. The problem is that real adversaries get past the edge routinely. Phishing works. Vulnerable web apps get pwned. Insiders go rogue. By the time a sophisticated attacker is in your network, the perimeter is no longer the question — the question is how long they get to wander around before someone notices.

The industry numbers on that question are bad. The 2024 IBM "Cost of a Data Breach" report puts the global mean time to identify a breach at 194 days. The same report names stolen credentials as the most common way in, and says that those breaches took the longest to identify and contain: 292 days. The 2024 Mandiant M-Trends report puts the global median dwell time at 10 days, which is the first time it's dropped below two weeks, and part of that improvement comes from ransomware, which announces itself: the median was 5 days for those intrusions and 13 days for all others. The long tail is still there. In about one in nine of Mandiant's investigations of 2023, the intruder had been inside for more than six months.

That gap is what deception is designed to close. The pitch is straightforward: plant artifacts that no legitimate user has any reason to touch, then watch them. If anyone touches one, you have a high-confidence signal that someone is in your environment who shouldn't be, and you have it independent of whether your EDR, SIEM, or NIDS produced anything.

The first formal articulation of this idea in modern security is usually credited to Clifford Stoll's 1989 book *The Cuckoo's Egg*, where he tracked a KGB-affiliated attacker through Lawrence Berkeley National Lab by leaving fake military documents on accessible systems and waiting for the attacker to read them. The contemporary commercial version is Thinkst Canary, which Haroon Meer started shipping in 2015 and which has had a noticeably outsized impact on how mature security programs think about detection.

### Honeypots vs Honeytokens

These get conflated a lot. They're related but operationally distinct.

A **honeypot** is a fake system — a fake SSH server, a fake industrial control device, a fake database. You stand it up somewhere, attackers find it, you watch what they do. The point is usually intelligence: understanding what the attacker tries, what tools they use, what credentials they have. Cowrie, T-Pot, and Conpot are well-known open-source honeypots.

A **honeytoken** is a fake artifact — a fake credential, a fake document, a fake URL. It lives inside your real environment. The point is usually detection: nobody has any reason to touch it, so the moment somebody does, you know they shouldn't be there.

The two complement each other. Honeypots tell you who's at your perimeter. Honeytokens tell you who's already inside. The tradeoff is mostly operational complexity — a honeypot is a system you have to maintain, monitor, and isolate from the rest of your network. A honeytoken is a file. You drop it where it belongs and forget about it until it fires.

This project builds honeytokens.

### Why Honeytokens Have Near-Zero False Positives

This is the killer feature. A typical EDR alert has a non-trivial false positive rate — legitimate admin behaviour looks weird, IT tools trigger heuristics, edge cases happen. SOC analysts spend a lot of their time chasing alerts that turn out to be benign, which creates alert fatigue, which is one of the ways real breaches go unnoticed.

Canary tokens are designed so that the false-positive rate is structurally close to zero. The token is something nobody has any reason to touch. The `payroll-q3.pdf` on the file share is a file that exists only as bait — no employee was told about it, no automated process indexes it, no backup job opens it. So when the page-open action fires from a workstation in Belarus at 2am, you don't argue with the alert. You wake up the on-call.

The qualifier "structurally close to zero" matters because the rate isn't actually zero. You get false positives when:

- An automated DLP or backup tool *does* open the file (DLP tools that "render" document previews are the classic offender). The fix is to exclude your tooling explicitly or to plant tokens where those tools won't reach.
- A search-engine crawler hits a URL token that leaked into a public page. The fix is to either tag the page `noindex` or accept the crawler as a benign trigger you've categorized.
- A staff member stumbles across the bait file out of curiosity. This is rare and is itself useful signal — it tells you a human is browsing places they don't belong.

The dedup gate in this project (15-minute Redis silence per token and source network) is partly a defense against the first two cases. If a crawler hits a URL token, you get one alert, not 200.

### MITRE Engage

MITRE Engage is the defensive companion to ATT&CK. ATT&CK is a taxonomy of what attackers do; Engage is a taxonomy of what defenders can do to deceive, deny, disrupt, and direct adversaries. It launched in 2021 (replacing the older Shield project) and lives at [https://engage.mitre.org/](https://engage.mitre.org/).

Engage has two kinds of IDs that matter here. An approach (`EAP`) says what the defender is after, an activity (`EAC`) says how to get there. The ones relevant to this project:

| ID | Kind | Name | What It Means |
|----|------|------|---------------|
| EAP0002 | Approach | Detect | Notice what the adversary is doing. Lures that work as tripwires are one of MITRE's own examples |
| EAP0004 | Approach | Direct | Move the adversary toward a path, or away from one |
| EAC0005 | Activity | Lures | Decoys, breadcrumbs, or bait meant to provoke a specific response |
| EAC0008 | Activity | Burn-In | Use a system until it has the traces that a system in use has: history, logs, sessions |
| EAC0011 | Activity | Pocket Litter | Put data around the lure that makes the whole scene credible |

Every token type in this project is a lure (**EAC0005**) that serves to detect (**EAP0002**). The `slowredirect` token also touches on **EAP0004 Direct**, since it sends the attacker on to a destination you choose. Burn-In and Pocket Litter are the part of the work that's *not* in the code. The generator gives you a believable `.env`; the lived-in laptop it sits on, and the other files on the share next to `customer-list.docx`, are up to you.

---

## Honeytoken Mechanics

Each token type relies on a specific behaviour of a specific format or protocol. Understanding the mechanism makes it clear *why* the token works and which adversaries it catches.

### 1. Web Bug (HTTP-fetched image)

**File:** `backend/internal/token/generators/webbug/generator.go`

**Mechanism:** Any HTTP client that fetches the URL fires the token. The artifact is a URL pointing at a JPEG, a 368x368 photo of a cat. The response includes `Cache-Control: no-store, no-cache, must-revalidate, max-age=0` and `Pragma: no-cache` so that proxies and the browser cache don't suppress a second fetch.

**Why a visible picture:** The classic web bug is a 1x1 transparent GIF that nobody notices. This one is an ordinary image, like the logo in a newsletter, and everyone who opens the page or the email sees it. Plant it where a picture fits. To serve your own, replace `asset/pixel.jpg` next to the generator with another JPEG and rebuild the backend. The types whose response should go unnoticed (PDF, DOCX, envfile) answer with the 1x1 GIF from `backend/internal/token/generators/pixel/pixel.go`.

**Who you catch:** Anyone who renders an HTML email that contains the URL, anyone who follows a link from a Slack/Teams preview-bot, anyone running a vulnerability scanner that follows URLs. The technique is exactly the same as marketing email pixel-trackers — both sides of the deception/surveillance fence use it.

**Real-world parallel:** In 2006, Hewlett-Packard used this technique to look for a leak in its own board. Its investigators sent a reporter an email from an invented insider, with a document that reported back when somebody opened it, and hoped that she would forward it to her source. It did not work, and [Congress questioned HP about it in a hearing](https://www.govinfo.gov/content/pkg/CHRG-109hhrg31472/html/CHRG-109hhrg31472.htm). Web bugs in the Thinkst Canary product fire this signal routinely in customer environments.

### 2. Slow Redirect (HTML interstitial with fingerprint capture)

**Files:** `generator.go` and `template.html` in `backend/internal/token/generators/slowredirect/`, and `HandleFingerprint` in `backend/internal/token/handler.go`

**Mechanism:** The artifact is a URL the attacker clicks expecting a normal redirect. The server returns an HTML page (`template.html`) instead. That page runs a fingerprinting script that POSTs back to `/c/{tokenID}/fingerprint` with a JSON payload: screen and window size, time zone, languages, platform, CPU cores, plugin names, and the vendor and renderer that WebGL reports. As soon as that request is through, the page goes on to the operator-specified destination, so the attacker doesn't realise anything weird happened.

**How slow is slow:** There is no timer. A normal redirect costs one round trip, this one costs two: one for the page and one for the fingerprint. The script waits for the answer to the second before it leaves, and if that request fails, it leaves anyway. A visitor without JavaScript sends no fingerprint; for them the page has a `<meta>` refresh to the destination. The hit itself is recorded in every case, when the page is requested.

**Why CSP:** The response sets `Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'` so the inline fingerprinting JS can run but the attacker's browser can't be coerced into loading external resources from our trigger page. Even though *we* control the HTML, treating it like an XSS sink is hygiene that matters when the page is technically attacker-influenced.

**Who you catch:** Anyone who clicks a phishing-bait link in a planted document, in a fake admin panel URL, in a "leaked" Slack message. The fingerprint is the differentiator — for the other URL-based token types you get little more than the IP and the User-Agent, and the attacker picks both. The WebGL renderer usually names the graphics card. Together with the screen size, time zone, and languages, that is often enough to recognise the same attacker across multiple fires. It is a clue and not a proof: all of it comes from the visitor's own browser, and somebody who expects the script can send any values they like. Commercial fingerprinting goes further, with canvas hashes and lists of installed fonts. This script collects neither.

**Real-world parallel:** Browser fingerprinting is the technique advertising networks use to track users across sites without cookies. Same primitive, pointed at adversaries. Mozilla's research at [https://wiki.mozilla.org/Security/Fingerprinting](https://wiki.mozilla.org/Security/Fingerprinting) catalogues the surface in detail.

### 3. PDF (page-open URI action)

**File:** `backend/internal/token/generators/pdf/generator.go`, with embedded template at `template/template.pdf`

**Mechanism:** The PDF spec allows a page to declare an "Additional Action" (`/AA`) dictionary. The `/O` key inside that dictionary specifies an action to take when the page is opened. One legal action type is `/URI`, which causes the PDF reader to fetch a URL. When Acrobat opens the document, it follows the URI; that fires our trigger.

**Why a byte-exact substitution:** A PDF is fundamentally a stream of objects with byte-offset cross-references. If you rewrite a string and accidentally change the file length, every offset in the xref table is wrong and most readers will refuse to open the file. The trick: bake a fixed-width placeholder (`HONEY_TRACK_URL_PADDED_TO_FIXED_WIDTH`, 76 bytes) into the template, then replace it with a URL padded with `?p=____...` until it's exactly 76 bytes. Same length, same offsets, file still valid.

**Why 76 bytes:** Long enough to hold `https://canary.example.com/c/abc123xyz789` plus some headroom for longer hostnames. A `PUBLIC_BASE_URL` of up to 61 characters fits. With a longer one the file could only be corrupted, so the form shows the PDF type as disabled and says why.

**Caveat:** Chrome and Firefox's built-in PDF viewers (PDFium and PDF.js) do not fetch the URL of a page-open action. PDFium runs a `/URI` action only after a click or a key press. So plan for this token type to fire in Adobe Acrobat and Acrobat Reader only. Foxit, macOS Preview, and other readers have not been tested with this template; drill A in [04 - Challenges](04-CHALLENGES.md) is a quick way to check the ones you care about.

**Real-world parallel:** Page-open URI actions are also the mechanism behind a class of PDF malware delivery, which is why some EDR products treat them as suspicious. We're using the same primitive defensively.

### 4. DOCX (footer with a linked image)

**File:** `backend/internal/token/generators/docx/generator.go`

**Mechanism:** A `.docx` file is a ZIP archive with a defined directory structure. The footer (typically `word/footer2.xml`) is an XML fragment that the editor renders at the bottom of every page. Ours draws a picture that is not in the archive: the footer's relationship file, `word/_rels/footer2.xml.rels`, marks the image as `TargetMode="External"` and names our URL as its target. To draw the picture, the editor has to fetch that URL. The picture sits inside an `INCLUDEPICTURE` field with the same URL, which is the older way to make Word load a remote picture. The template carries a placeholder in both files, and minting a token replaces it with the real URL.

**Why footer2.xml specifically:** Word's relationship files (`.rels`) decide which footer XML the document uses. Different templates use different paths (`footer1.xml`, `footer2.xml`, `footer3.xml`). Our `builddocxtemplate` build tool is responsible for picking the right one for the template we ship; the runtime generator just preserves whichever filename the template uses.

**Why ZIP-aware rewrite:** You cannot just `sed -i` a `.docx` file — the ZIP central directory records the size of each entry, and if you change the entry size without rewriting the central directory the file becomes corrupt. The generator opens the template as a `zip.Reader`, streams each entry to a `zip.Writer`, replaces the placeholder wherever it occurs, and lets the writer rebuild the central directory.

**Who you catch:** Anyone who opens the stolen document in LibreOffice, which requests the linked image while it loads the file (tested with 25.2). Microsoft Word, Pages, and the cloud viewers (Google Docs, Office Online) have not been tested with this template. For a file that came from the internet or an email, expect Word's Protected View to hold the request back until the reader clicks Enable Editing.

**Real-world parallel:** Office documents with remote-resource references have been a malware delivery vector for years (Follina / CVE-2022-30190 is the most famous recent example, though that one used MSDT not a footer URI). Same mechanism, pointed defensively.

### 5. Envfile (fake `.env` with embedded canary)

**Files:** `backend/internal/token/generators/envfile/generator.go` and `recipes/{aws,db,github,stripe}.go`

**Mechanism:** The artifact is a plain-text `.env` file containing a mix of fake credentials. You choose the recipes when you mint the token (each produces a realistic block of fake `AWS_ACCESS_KEY_ID=...`, database URLs, a GitHub token, or Stripe keys). The generator adds one more section with the canary in it and puts all sections in random order:

```
INTERNAL_METRICS_ENDPOINT=https://your-canary-host/c/{tokenID}
INTERNAL_METRICS_TOKEN=tok_live_{32-char-random}
```

The first time the attacker tries to use the `INTERNAL_METRICS_ENDPOINT` — typically by curling it as part of recon, or by running the application that consumed the `.env` and hit the endpoint as part of startup — the token fires. The method and the rest of the path do not matter: a metrics client that sends `POST /c/{tokenID}/api/v1/series` fires it as well as a plain GET, and the event stores the method, path, and query string of the request.

**What does not fire:** The `INTERNAL_METRICS_ENDPOINT` URL is the only thing in the file that anybody watches. The AWS, Stripe, GitHub, and database values are random strings that belong to no account. An attacker who tries the AWS key gets an error from AWS, one who tries the database URL looks for a host called `db.internal`, and this server hears of neither. So the token catches whoever requests the URL, and nobody who only uses the credentials. For that, a credential has to be real, and somebody has to watch the account it belongs to. Challenge 6 in [04 - Challenges](04-CHALLENGES.md) is about that.

**Why fake credentials matter:** They make the lure believable. An `.env` that's just `INTERNAL_METRICS_ENDPOINT=...` and nothing else screams honeypot. An `.env` with five sections of plausible AWS/DB/GitHub/Stripe credentials and *one* canary line buried in the middle looks like an unsanitised production config file the developer forgot to gitignore. The recipes are deliberately constructed to match real credential formats (AWS keys start with `AKIA`, Stripe live keys start with `sk_live_`, GitHub PATs start with `ghp_`, etc.). The prefix alone is not enough. An AWS key ID uses only the 32 characters `A-Z` and `2-7`, and a GitHub token ends in a checksum of its own body. Scanners such as gitleaks look for the first, and anybody can compute the second offline, so the recipes get both right.

**Real-world parallel:** Attackers collect `.env` files at scale. Unit 42 describes [a campaign from 2024](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/) that searched 110,000 domains for exposed ones and got more than 90,000 variables out of them. The first thing those attackers did with an AWS key was to ask AWS whose it is (`GetCallerIdentity`). A script like that never requests the URL in our file, so this token stays silent. It speaks up when a person goes through the loot and tries the endpoint, or when somebody starts an application with the stolen file.

### 6. Kubeconfig (fake cluster credential)

**Files:** `backend/internal/token/generators/kubeconfig/generator.go`, `handler.go`, `apirequest.go`, template at `template.yaml.tmpl`

**Mechanism:** The artifact is a Kubernetes `kubeconfig` YAML file pointing at our server's `/k/{tokenID}` path. The bearer token in the file is `{tokenID}` itself. When the attacker copies the file to their machine and runs `kubectl --kubeconfig=stolen.yaml get pods`, kubectl tries to authenticate against our server. Our wildcard `/k/{tokenID}/*` route catches the request — including the API path kubectl appends — and fires the trigger.

**Why a wildcard route:** kubectl never asks for `/k/{tokenID}` itself. It appends the part of the Kubernetes API it wants, for example `/k/{tokenID}/api?timeout=32s` for `get pods` and `/k/{tokenID}/version` for `version`. The handler in `backend/internal/token/handler.go` registers `r.HandleFunc("/k/{id}", ...)` and `r.HandleFunc("/k/{id}/*", ...)` so kubectl's appended path doesn't bypass the trigger.

**Who you catch:** Anyone running `kubectl` against the stolen config. This is gold for catching post-exploitation lateral-movement attempts in cloud-native environments, where compromised CI runners and developer laptops typically have a `~/.kube/config` with cluster admin or near-admin permissions.

**Real-world parallel:** TeamTNT's [Hildegard malware](https://unit42.paloaltonetworks.com/hildegard-malware-teamtnt/) searched the hosts it infected for credential files, Kubernetes service tokens among them, and sent what it found to its operators. A kubeconfig that nobody uses is bait for the moment when they try it.

### 7. MySQL (real wire-protocol decoy)

**Files:** `backend/internal/token/generators/mysql/protocol.go`, `server.go`, `handler.go`, `generator.go`

**Mechanism:** This is the most ambitious token. The artifact is a connection string like `mysql://canary_abc123xyz789@db.your-host.com:33606/internal_db`. When the attacker uses the `mysql` CLI or a programmatic MySQL client to connect, they hit a TCP listener on our server. Our listener speaks the **real** MySQL v10 wire protocol: it sends a `HandshakeV10` packet with server version `5.7.40-log`, reads the client's auth response, and extracts the username. Whatever the name is, the listener replies with a properly formatted ERR packet carrying SQL state `28000` and the standard MySQL error message, and hangs up:

```
Access denied for user 'canary_abc123xyz789'@'attacker-ip' (using password: NO)
```

Only then does it look at the name. If it starts with `canary_` (`mysqlUsernamePrefix` in `backend/internal/token/generators/mysql/handler.go`), the rest of it is a token ID, and a hit on that token is recorded.

The connection string has no password in it, so a client that uses it unchanged reads `NO`. One that tries a password reads `YES`, as it would on a real server. They'll probably try a few passwords, then give up. Each attempt records an event.

**Why a real wire protocol:** Two reasons. First, it catches programmatic clients, not just CLI tools — a leaked connection string is more likely to be tried by an exfil tool's automated credential validator than by a human typing into a terminal, and those tools expect a real protocol. Second, the error message is the giveaway: a TCP listener that just closes the connection or returns garbage would tell the attacker immediately that something is off, and they might pivot to investigating. A real `Access denied` makes them assume the password is just wrong.

**Why everybody gets the same treatment:** In this protocol the server speaks first. It has sent its version before it knows who is calling, so a port scanner reads it as well, and nothing in it may hint at a canary. An intruder may also try `root` before the name from the file. That login gets the same `Access denied`, and so does a `canary_` name that no token has. Only a hit on a real token is recorded.

The numbers in the greeting have to look right too, because `nmap`'s `mysql-info` script prints them. A real server counts its connections, so the ID in the greeting goes up by one each time. The random challenge for the password hash (the `auth-plugin-data` below) is made of 7-bit characters only. An ID that jumps around or a challenge full of binary bytes would tell a careful intruder that this is not MySQL. So the decoy counts as well, from a random start, and uses the same characters.

**What it misses:** The decoy does not offer TLS. A client that insists on it hangs up before it names a user, so there is nothing to record. The MariaDB 11.4 client does that whenever you give it a password, unless you add `--skip-ssl`.

**The packet layout** (from `protocol.go`):

```
Packet:
  [3 bytes payload length LE] [1 byte sequence id] [payload]

HandshakeV10 payload:
  protocol version (0x0a) | server version "5.7.40-log\0" |
  connection id (4 bytes LE) | auth-plugin-data part 1 (8 bytes) | filler 0x00 |
  capability flags lower (2 bytes LE = 0xf7ff) | charset (0x21 utf8mb3) |
  status flags (2 bytes LE = 0x0002) | capability flags upper (2 bytes LE = 0x81ff) |
  auth-plugin-data length (0x15) | reserved (10 bytes) |
  auth-plugin-data part 2 (12 bytes) | filler 0x00 |
  plugin name "mysql_native_password\0"

ERR packet payload:
  0xff | error code 1045 (LE) | '#' | sql state "28000" |
  "Access denied for user '<user>'@'<host>' (using password: <YES|NO>)"
```

**Real-world parallel:** Connection strings in stolen `.env` files are the bread and butter of post-exploitation credential validation. An automated tool that finds `DATABASE_URL=mysql://...` and tries to connect to it is a routine part of modern attack pipelines. This token type catches that behaviour with high fidelity because it pretends to be exactly the system the attacker is testing for.

---

## Operational Considerations

### Making the Lure Believable

A canary token only works if the attacker actually touches it. The technical mechanism is the easy part; the social engineering is the hard part. Every deployment decision should ask: "would a real attacker, mid-pivot, find this and decide it's worth investigating?"

A few rules from the Thinkst playbook and from real practitioners:

- **File names matter.** `password.docx` is a cliche and savvy attackers may skip it. `customer-q3-2026.docx` or `Vendor-Onboarding-2024.docx` blends in. Match your real document naming conventions.
- **Surrounding context matters.** A `.env` file alone in a directory looks staged. A `.env` next to `docker-compose.yml`, `app.py`, `requirements.txt`, and a `node_modules/` directory looks like a real repo somebody forgot to clean up.
- **Modification timestamps matter.** Use `touch -d "2 weeks ago"` on your honey files so they don't all share a fresh creation time.
- **Don't deploy too many.** If half the files on a share are canaries, the noise tells the attacker something. Plant a handful per host, in places the attacker has to look for.

### Dedup and Why It Matters

Every honeytoken deployment hits this problem within the first week: somebody scans the URL, or a backup process opens a file, or the attacker's tooling retries on failure, and your alert channel floods. The dedup gate in this project (`backend/internal/event/service.go` + Redis `dedup:trigger:{tokenID}:{network}`) silences the second-through-Nth event from the same source network for 15 minutes after the first. The network is the full address for IPv4 and the /64 for IPv6, because a single IPv6 host can usually pick any address in its /64.

The events are still recorded in Postgres, but only the first one fires a notification. What is stored is capped in two ways, because anybody who has a trigger URL can send as many requests as they like. Text from a request is cut at 1024 bytes, and every five minutes each token is cut back to 100 events, the 90 newest and the 10 oldest. The oldest ones stay because they hold the first contact, which a hundred more requests would otherwise push out. `NOTIFY_RETENTION_LIMIT` changes the 100, and 0 keeps everything.

The manage page has two numbers for this. `triggers` counts every hit there has ever been, also those whose events are gone. `silenced sources` counts the source networks whose repeats raised no alert: ten more requests from one address make it 1, not 10. It goes back to 0 once 15 minutes pass without such a repeat. In the event log below, each of those hits has the status `deduped`.

15 minutes is a deliberate tradeoff. Long enough to cover most retry-loops and scan bursts. Short enough that a returning attacker after lunch produces a fresh alert.

The silence is only justified if somebody has heard the first alert. When it cannot be delivered, the 15 minutes shrink to 30 seconds, and the next hit after that alerts again.

### Enumeration Resistance

A naive trigger handler does this:

```
GET /c/abc                  → 404 Not Found
GET /c/abc123xyz789         → 200 OK + pixel + record event
```

An attacker who finds a leaked log entry mentioning a `/c/...` URL can now enumerate which token IDs are real by trying URLs and watching the status codes. That's bad — it lets them suppress the alert by not actually opening the file, or it tells them the system is a canary and they should pivot.

The trigger handler in this project does this instead:

```
GET /c/abc                  → 200 OK + pixel  (no event recorded)
GET /c/abc123xyz789         → 200 OK + pixel  + record event
```

The status, the headers and the body are the same, so the answer doesn't tell the attacker whether the ID is real. That holds for the token types whose URL is not meant to be looked at:

| Token type | A real ID answers with | An unknown ID answers with |
|------------|------------------------|----------------------------|
| `docx`, `pdf`, `envfile` | the 1x1 GIF | the same GIF |
| `mysql`, tried under `/c/` | the 1x1 GIF, and nothing is recorded | the same GIF |
| `kubeconfig`, and any other type, under `/k/` | a Kubernetes `403 Forbidden` | the same `403` |
| `webbug` | the picture | the 1x1 GIF |
| `slowredirect` | the HTML page | the 1x1 GIF |

The last two cannot hide. A web bug has to show its picture and a redirect has to redirect, so whoever holds such a URL can compare it with a made-up one and see the difference. A `kubeconfig` hides only under `/k/`, the path that is written in the file: under `/c/` it still answers like Kubernetes, and a made-up ID does not. The timing also gives something away for everything that answers over HTTP: a real hit is written to Redis and Postgres before the answer goes out, and that takes measurably longer than a lookup that finds nothing. The MySQL decoy does not have that weakness. It refuses a login first and looks for the token afterwards.

None of this is free for the attacker. The only way to test an ID is to request it, and a request for a real one is a hit.

### Operator Token Compromise

The admin API is gated by a single bearer token in `OPERATOR_TOKEN`. If that token leaks, an attacker can list every token you've deployed and which alert channels they fire on — i.e. they get a map of your entire deception infrastructure. The list also has the manage URL of each token, and with that they can delete it and its events. The middleware compares with `subtle.ConstantTimeCompare` to prevent timing-based recovery of the token. The deployment guidance is: rotate `OPERATOR_TOKEN` periodically, log all `/api/admin/*` access at the reverse-proxy layer, and treat any unauthorized admin request the same way you'd treat unauthorized access to a SIEM.

---

## Real-World Incidents Where Honeytokens Could Have Mattered

A short selection from public post-mortems:

**The DNC breach (2016).** APT29 (Cozy Bear) had been in the DNC's network since the summer of 2015, and APT28 (Fancy Bear) got in as well in April 2016. The FBI first called in August 2015, but the DNC's staff found nothing. What gave APT28 away, on April 28, was that somebody accessed the password vaults of several users, [which nobody on the staff would do](https://docs.house.gov/meetings/IG/IG00/CPRT-116-IG00-D080.pdf). CrowdStrike, called in two days later, identified both groups. Honey credentials in service accounts and on file shares could have given that kind of signal months earlier; service-account credentials in particular are textbook honeytoken candidates because no human ever logs in with them.

**SolarWinds / SUNBURST (2020).** The supply-chain compromise of the Orion update channel put a backdoor into updates that about 18,000 customers downloaded from March 2020 on. APT29 went further in a small part of those networks, by the [White House's count](https://bidenwhitehouse.archives.gov/briefing-room/press-briefings/2021/02/17/press-briefing-by-press-secretary-jen-psaki-and-deputy-national-security-advisor-for-cyber-and-emerging-technology-anne-neuberger-february-17-2021/) 9 federal agencies and about 100 companies, and nobody made it public until December. The attack relied heavily on legitimate-looking outbound C2 traffic and credentialed lateral movement. Honey credentials in Active Directory service accounts and honey URLs in internal wikis would have given many of the victim networks a high-confidence detection. The campaign surfaced through one small alert: an employee's account at FireEye had registered a second phone for two-factor login, and [the employee knew nothing about it](https://www.intelligence.senate.gov/wp-content/uploads/2024/08/sites-default-files-documents-os-kmandia-022321.pdf). A honeytoken gives the same kind of signal, and there is nobody you have to ask first.

**Twilio breach (2022).** A phishing campaign compromised employees' credentials and gave the attackers access to internal systems for several days. The measures that [Twilio published](https://www.twilio.com/en-us/blog/archive/2022/august-2022-social-engineering-attack) were FIDO2 tokens for all employees, more layers of control in the VPN, fewer functions in its admin tools, shorter token lifetimes, and training. None of them raises an alarm about an attacker who is already in. Honey credentials in internal tooling and honey URLs in internal docs would.

**Uber breach (2022).** A social-engineering compromise of an Uber contractor's account let the attacker pivot to internal admin tools and dump credentials from a PowerShell script that contained a privileged Thycotic password. By their [own account](https://www.bleepingcomputer.com/news/security/uber-hacked-internal-systems-breached-and-vulnerability-reports-stolen/), the attacker found that script on a network share while scanning the internal network. A honey credential in another script on that share would have raised an alert as soon as they tried it.

The pattern: in every case, the attackers spent meaningful time inside the network looking for credentials, files, and infrastructure to pivot through. Every minute of that is a minute a planted honeytoken could fire.

---

## Mapping to MITRE ATT&CK (Defensive View)

Honeytokens don't map cleanly to ATT&CK because ATT&CK catalogues attacker behaviour, not defender behaviour. They map to MITRE Engage, which we covered above. But here is the inverse mapping — for each token type, the *attacker techniques* it detects:

| Token | Attacker Techniques Detected |
|-------|------------------------------|
| `webbug` | T1213 (Data from Information Repositories) — anyone reading planted internal docs; T1114 (Email Collection) if planted in email |
| `slowredirect` | T1213 (Data from Information Repositories): anyone who follows a link in a planted document or message; T1595.003 (Active Scanning: Wordlist Scanning): scanners hitting fake admin URLs |
| `pdf`, `docx` | T1213 (Data from Information Repositories); T1005 (Data from Local System) — anyone exfiltrating planted files |
| `envfile` | T1552.001 (Credentials in Files) — anyone who found the file and requests the URL in it. Not T1078 (Valid Accounts): nobody notices the fake credentials being tried |
| `kubeconfig` | T1552.001 (Credentials in Files); T1078.004 (Cloud Accounts); T1613 (Container and Resource Discovery) |
| `mysql` | T1552.001; T1078; T1110.001 (Brute Force: Password Guessing) — the other passwords tried after the first failure |

A defender mapping their detection coverage against ATT&CK can use this table to claim coverage on credential-access and discovery techniques that other detection sources (EDR, NIDS, SIEM) often miss because the attacker behaviour is too quiet to register on signature- or anomaly-based monitoring.

---

## Further Reading

- Thinkst Canary product documentation: [https://docs.canary.tools/](https://docs.canary.tools/) — the commercial reference for how this technology gets used in mature environments.
- Canarytokens (open source, released two months after Canary): [https://canarytokens.org/generate](https://canarytokens.org/generate) — Thinkst's free hosted version, with a wider token catalogue than this project.
- MITRE Engage: [https://engage.mitre.org/matrix/](https://engage.mitre.org/matrix/) — the defensive deception matrix.
- The invented SDINET files in *The Cuckoo's Egg* by Clifford Stoll (1989) — the original.
- ["Bring Back the Honeypots"](https://thinkst.com/stuff/bh2015/thinkst_BH_2015_notes.pdf) by Haroon Meer and Marco Slaviero (talk at Black Hat USA 2015, slides with notes) — the modern doctrine, from the person who built Thinkst.
- Verizon 2024 DBIR: [https://www.verizon.com/business/resources/reports/dbir/](https://www.verizon.com/business/resources/reports/dbir/) — annual data on breach causes, attackers, and attack patterns.
- IBM Cost of a Data Breach 2024: [https://www.ibm.com/reports/data-breach](https://www.ibm.com/reports/data-breach) — annual MTTI/MTTC numbers (mean time to identify and to contain).

The architecture and code-walkthrough modules ([02 - Architecture](02-ARCHITECTURE.md), [03 - Implementation](03-IMPLEMENTATION.md)) take the theory above and show you exactly how each piece is implemented.
