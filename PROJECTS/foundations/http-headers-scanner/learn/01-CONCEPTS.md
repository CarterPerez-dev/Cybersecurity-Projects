# Core Concepts

This file explains the security ideas the scanner is built on. By the end you should know what HTTP is, what a header is, why the six headers we check exist, and what kind of attack each one stops.

Read this file before the code. The code is short; the concepts behind it are what take the time.

## 1. What HTTP actually is

When you type `github.com` into your browser, something has to go fetch the page. That "something" speaks a protocol called **HTTP** (HyperText Transfer Protocol). HTTPS is the same protocol with encryption wrapped around it.

The basic shape of an HTTP conversation is:

```
                       HTTP request
   ┌─────────────┐ ───────────────────────▶ ┌─────────────┐
   │             │                          │             │
   │   Browser   │                          │   Server    │
   │   (you)     │                          │  (github)   │
   │             │ ◀─────────────────────── │             │
   └─────────────┘       HTTP response      └─────────────┘
```

You (the browser) send a **request**. The server sends back a **response**. The request says "I would like the page at /home/index.html, please." The response says "Here is that page. Also, here is some information about the page."

Both the request and the response are just **text**, with a specific layout.

### What a real response looks like

If you stripped away the encryption and watched the bytes coming back from a website, you would see something like this:

```
HTTP/2 200
content-type: text/html; charset=UTF-8
content-length: 1256
strict-transport-security: max-age=31536000
x-frame-options: DENY
cache-control: max-age=600
date: Wed, 13 May 2026 12:00:00 GMT

<!doctype html>
<html>
  <head><title>Example Domain</title></head>
  <body>...</body>
</html>
```

Three parts to notice:

1. **The status line.** `HTTP/2 200` means "HTTP version 2, status code 200." 200 means "OK, here is your page." 404 would mean "I do not have that page." 500 would mean "I broke trying to make that page."
2. **The headers.** Everything between the status line and the blank line. Each header is one line, in the format `name: value`. There can be dozens of them.
3. **The body.** Everything after the blank line. The actual HTML, image, JSON, or whatever else the server is sending you.

The **headers** are what this scanner cares about. Some headers are about caching, content type, cookies, and so on. We ignore those. A specific six headers exist for security, and that is what we grade on.

### Why headers are case insensitive

You will sometimes see `Strict-Transport-Security` and sometimes `strict-transport-security`. **They mean the same thing.** RFC 9110, the official spec for what HTTP messages mean, says header names are case insensitive. Different servers and proxies use different casing. The scanner has to handle all of them, which is why we lowercase both sides before comparing.

## 2. What a security header actually is

A security header is just a regular HTTP header with a name the browser has been programmed to recognise as a security instruction. There is nothing magic about them. The server sends `Strict-Transport-Security: max-age=31536000` and the browser thinks "ah, the website is telling me to remember to only use HTTPS to talk to it for the next 31,536,000 seconds (one year)."

If the server forgets to send the header, the browser falls back to its default behaviour. For most of the headers we grade, that default is "do whatever, no special protections," and attackers count on it. The clear exception is `Referrer-Policy`, where current browsers have a safe default (section 3.5).

So security headers are basically a **promise** the website makes to your browser. "Trust me, I never serve content over plain HTTP. If you ever see me on plain HTTP, somebody is lying to you, ignore them."

## 3. The six headers we grade

The scanner checks six headers. Each one stops a specific class of attack. We will go through them one by one.

### 3.1 Strict-Transport-Security (HSTS): severity HIGH

**What it tells the browser**

"For the next N seconds, only ever talk to me over HTTPS. Never plain HTTP. If somebody hands you a link to `http://my-site.com`, upgrade it to `https://` before you make the request."

**The attack it stops: SSL stripping**

Imagine you are at a coffee shop and you type `github.com` into your browser (no `https://` prefix). An older browser tries `http://github.com` first. (Current ones try HTTPS first, but can fall back to HTTP if it does not answer, and an attacker in the middle can make sure that it does not. GitHub itself is on the preload list, so take its name as a stand-in here.) GitHub's server then says "actually, please use HTTPS" and redirects you. The browser follows the redirect, switches to HTTPS, and now everything is encrypted.

In the gap between "you sent a plain HTTP request" and "the redirect came back," an attacker on the same wifi (running a laptop with `bettercap` or `sslstrip`) can intercept everything. They sit in the middle:

```
   ┌────────┐    plain HTTP    ┌──────────┐    HTTPS    ┌────────┐
   │  You   │ ───────────────▶ │ Attacker │ ──────────▶ │ GitHub │
   └────────┘                  │  (MITM)  │             └────────┘
                               └──────────┘
```

The attacker keeps talking to GitHub over real HTTPS, but talks to you over plain HTTP, and rewrites every `https://` link in the page back to `http://` so you never escape. You think the site looks normal. The attacker reads your password.

**How HSTS stops it.** The first time you visit GitHub successfully over HTTPS, your browser remembers the `Strict-Transport-Security` header. Next time, even if you type `http://github.com`, the browser refuses to send a plain HTTP request at all. It upgrades to `https://` locally, before any packet leaves your machine. The attacker's "intercept the plain HTTP step" trick stops working.

**What the value looks like**

```
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

- `max-age=31536000`: remember this rule for 31,536,000 seconds (one year).
- `includeSubDomains`: apply the rule to `api.github.com`, `docs.github.com`, everything ending in `github.com`.

**Why the scanner requires a positive `max-age`.** A server could send `Strict-Transport-Security:` with no value, or `Strict-Transport-Security: max-age=0`. Both are useless. `max-age=0` actively **disables** HSTS (it tells the browser to forget any previous HSTS rule for this site). So presence alone is not enough. The scanner reports `weak` unless `max-age` is a number above zero, which catches both the empty case and the deliberately-zero case.

Browsers are picky about the rest of the value too, and the scanner looks for the usual mistakes. Quotes around the number are fine (`max-age="31536000"`). A missing semicolon is not (`max-age=31536000; includeSubDomains preload`), and neither is a comma in its place (`max-age=31536000; includeSubDomains, preload`) or a second `max-age`. Browsers ignore the whole header then, so the scanner reports `weak`. And when a server sends the header twice, only the first one counts, even if it says `max-age=0`.

**Real example.** Moxie Marlinspike's sslstrip demo at Black Hat 2009 made this attack famous. HSTS became a standard in 2012, but sites were slow to pick it up. In 2016, Netcraft found it on only 1 in 20 HTTPS servers, and many banks were among those without it. In June 2026, about 31% of the top million sites that answered a scan sent the header.

### 3.2 Content-Security-Policy (CSP): severity HIGH

**What it tells the browser**

"Here is the exact list of places I am willing to load scripts, styles, images, fonts, frames, and other resources from. If you see something on the page asking you to load from anywhere else, refuse."

**The attack it stops: cross-site scripting (XSS)**

XSS is when an attacker manages to inject their own JavaScript into a page that other users will see. Classic example:

```
Comment box on the site allows: I love this product!
Attacker types:                 <script>steal_cookie()</script>
Site displays it verbatim.
Now every user who loads the comment runs the attacker's JS in their session.
```

That JS runs with the full trust of the website, so it can read cookies, read the page's session token, send requests to the API as the user, and so on. XSS was number 7 in the OWASP Top 10 of 2017. Since 2021 it counts as a kind of Injection, which is number 5 in the 2025 list.

**How CSP stops it.** The website tells the browser "scripts may only come from `https://my-site.com` or from `https://cdn.my-site.com`." When the browser sees `<script>steal_cookie()</script>` embedded inline in the HTML, it goes "that script does not come from one of the allowed origins, I refuse to run it." The injected XSS just becomes inert text.

**What the value looks like**

```
Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.example.com
```

- `default-src 'self'`: for anything not specifically listed below, only allow content from this exact site.
- `script-src 'self' https://cdn.example.com`: JavaScript can come from this site or from cdn.example.com.

A real CSP is much longer because real sites pull in fonts, analytics, embeds, etc. A good CSP **never** contains `'unsafe-inline'` for scripts (which would allow the inline `<script>` tags an XSS attack relies on).

**Real example.** GitHub's CSP is long, and they tightened it step by step. The first version from 2013 still allowed scripts from github.com itself. By 2016, scripts could only come from GitHub's separate domain for assets, so a script that an attacker manages to store on github.com does not run. You can see it yourself: load github.com in your browser, open dev tools, look at the response headers.

**Why we only check for presence.** Parsing CSP properly is hard. Mozilla's HTTP Observatory does a much deeper analysis (checks for `unsafe-inline`, wildcard origins, missing `default-src`, etc.). Our scanner only checks that the header is there and not blank. That is the right call for a foundations project: graduate to the Observatory once you want the deeper analysis. The one directive we do read is `frame-ancestors`, and it counts toward clickjacking (section 3.4), not toward the CSP row.

### 3.3 X-Content-Type-Options: severity MEDIUM

**What it tells the browser**

"When I send you a file, I am telling you its type with the `Content-Type` header. Believe me. Do not look at the bytes and decide for yourself."

**The attack it stops: MIME sniffing**

Older versions of Internet Explorer had a "helpful" feature: if a server said a file was `text/plain` but the contents looked like HTML, IE would treat it as HTML and render it. The intent was to be forgiving toward misconfigured servers. The effect was a massive security hole.

Attack: a website lets users upload a profile picture. Attacker uploads a file named `cute_cat.gif` whose first bytes look like a valid GIF, but contains `<script>steal_everything()</script>` further in. Server stores it. Server later serves it back to other users with `Content-Type: image/gif`. IE looks at the bytes, sees the `<script>` tag, says "this is actually HTML" and runs the script. Now the attacker has XSS via image upload.

**How the header stops it.** `X-Content-Type-Options: nosniff` tells the browser "do not second-guess my Content-Type." If I say `image/gif`, you treat it as an image, full stop. The script tag never runs.

**What the value looks like**

```
X-Content-Type-Options: nosniff
```

That is literally the only allowed value. The header is the most boring of the six because there is one correct setting and that is it.

**Why the scanner requires `nosniff`.** Some misconfigured servers send `X-Content-Type-Options: off` or other garbage. Browsers accept the word `nosniff` (in capitals or not) and nothing else. Even a stray semicolon, `nosniff;`, makes them ignore the header. So we report `weak` unless the value is exactly `nosniff`.

**Real example.** The picture attack above worked up to IE 7. IE 8 (2009) stopped treating images as HTML and introduced `nosniff`. The header still matters in current browsers. Without it, an ordinary `<script>` tag will run a file even if the server labels that file as plain text. An attacker who can upload `notes.txt` can then load it as a script. With `nosniff`, a `<script>` tag only runs files that the server labels as JavaScript.

### 3.4 X-Frame-Options: severity MEDIUM

**What it tells the browser**

"Do not let other websites put me inside an `<iframe>` on their pages."

**The attack it stops: clickjacking**

Imagine the attacker makes a webpage that says:

```
   ┌────────────────────────────────────────┐
   │  Win a free iPhone! Click here!        │
   │                                        │
   │   ┌──────────────────────────┐         │
   │   │ [INVISIBLE iframe with   │         │
   │   │  github.com loaded       │         │
   │   │  inside it, positioned   │         │
   │   │  so the "Delete repo"    │         │
   │   │  button sits exactly     │         │
   │   │  over the "Click here"   │         │
   │   │  button]                 │         │
   │   └──────────────────────────┘         │
   └────────────────────────────────────────┘
```

You are logged into GitHub in another tab. You see the "free iPhone" page on attacker's site. You click. The click does not land on the visible "Click here" button. It passes through the transparent iframe and lands on GitHub's "Delete repo" button. Your session cookie travels with the click. GitHub thinks you wanted to delete the repo, so it deletes it.

This is **clickjacking**. The CSS to set up the overlay is trivial. What stops it is the victim site refusing to be framed. (A session cookie marked `SameSite=Lax` or `SameSite=Strict` helps too, because browsers do not send it to a page inside somebody else's iframe.)

**How the header stops it.** `X-Frame-Options: DENY` tells the browser "if you see me being loaded inside an iframe on any other page, refuse to render me." The clickjacking iframe stays blank. Click goes nowhere harmful.

**What the value looks like**

```
X-Frame-Options: DENY            # never allow framing, ever
X-Frame-Options: SAMEORIGIN      # only allow framing by pages on the same domain
```

Those are the only two values that work. You may still find guides that recommend `ALLOW-FROM https://partner.com`. Current browsers do not know it and act as if you had sent no header, so every site can frame the page. The scanner reports such values as `weak`.

**The modern way: `frame-ancestors`.** `X-Frame-Options` is the old way. The modern way is a directive inside `Content-Security-Policy`:

```
Content-Security-Policy: frame-ancestors 'none'                   # like DENY
Content-Security-Policy: frame-ancestors 'self'                   # like SAMEORIGIN
Content-Security-Policy: frame-ancestors https://partner.com      # what ALLOW-FROM tried to be
```

When a site sends both, browsers obey `frame-ancestors` and ignore `X-Frame-Options`, so the scanner does too. If the CSP has a `frame-ancestors` directive, the `X-Frame-Options` row shows how good that directive is. A site that only sends `frame-ancestors 'none'` gets `ok`. A site that sends `frame-ancestors *` gets `weak`, even with `X-Frame-Options: DENY` right next to it, because `*` lets everyone in.

**Real example.** Adobe's Flash settings page in 2008 was clickjackable. In 2009, a page with a button that said "Don't Click" had Twitter's own "Update" button lying invisibly on top of it, and everybody who clicked while logged in to Twitter posted a link to that page. Facebook had a clickjacking worm in 2010 that spread via "likes" on rigged pages. The pattern is the same every time.

### 3.5 Referrer-Policy: severity LOW

**What it tells the browser**

"When you leave my page to go to another site, do not tell that other site exactly which page you came from."

**The leak it stops: referer leakage**

Browsers send a `Referer` header with most outgoing requests that says "the user got here from this URL." Yes, the spelling is `Referer` with one R. That was a typo in the original HTTP spec from 1996 and we are stuck with it forever. Hilarious.

Why this matters. Suppose your website has URLs like:

```
https://my-site.com/password-reset?token=abc123xyz
```

A user lands on that page, clicks an external link (say, to a YouTube help video). An older browser tells YouTube "this user came from `https://my-site.com/password-reset?token=abc123xyz`." YouTube now has the user's password reset token in their access logs. Anyone with log access at YouTube has it too.

This has happened in real life many times. The pattern: secret tokens in URLs leak via the Referer header to every third-party resource the page loads.

Browsers have since changed their default. If you send no policy, a current browser only tells YouTube "this user came from `https://my-site.com/`," without the path and the token. The old leak can come back when a site asks for it, by sending `unsafe-url` or `no-referrer-when-downgrade`.

**How the header stops it.** `Referrer-Policy: strict-origin-when-cross-origin` says "when the user goes to another site, only tell that site my origin (`https://my-site.com`), never the full URL with query params. Hide the path and query string." That is the same as the new default. Sending it yourself makes it certain, whatever browser your visitors use.

**What the value looks like**

```
Referrer-Policy: strict-origin-when-cross-origin
Referrer-Policy: no-referrer                       # most paranoid
Referrer-Policy: same-origin                       # safe for outbound links
```

**Why the scanner checks the value.** A site that sends `unsafe-url` is worse off than a site that sends nothing, because it switches the safe default off. The scanner accepts the three values above plus `strict-origin`, and reports everything else as `weak`. A site may also list several policies with commas between them, so that older browsers can pick one they know. Browsers use the last one they know, so the scanner looks at the end of the list.

**Why severity is LOW.** Referer leakage is real and bad, but it depends on the site putting secrets in URLs in the first place, which is a separate mistake. Current browsers also protect you when the header is missing. It is a useful belt-and-suspenders defence, but missing it is not a guaranteed loss.

### 3.6 Permissions-Policy: severity LOW

**What it tells the browser**

"This page does not use the camera. Do not let any code on this page, including embedded third-party scripts, ask the user for camera access."

You can do this for camera, microphone, geolocation, USB devices, payment APIs, accelerometer, and a long list of other browser features.

**The attack it stops: feature abuse through compromised third parties**

Imagine your site embeds an analytics script from a third party. That third party gets hacked. The attacker pushes a malicious update to the analytics script. Now every page on your site that includes the script is running attacker code with access to whatever the browser allows. If the attacker writes `navigator.mediaDevices.getUserMedia({ audio: true })`, the user gets a "this site wants to use your microphone" prompt. Many users will click yes because they trust your site.

**How the header stops it.** `Permissions-Policy: camera=(), microphone=()` tells the browser "no code on this page may request camera or microphone, regardless of source. Do not even show the prompt." The attacker's script gets a denied response and moves on.

**What the value looks like**

```
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()
```

The empty parentheses mean "no origins are allowed to use this feature." You can also explicitly allowlist origins, but for most sites the right answer for most features is "nobody."

**Why the scanner checks the value.** `camera=*` means "every origin may use the camera," and so does `camera=(*)`. A header like that is there but limits nothing. The scanner wants to see at least one feature with a real limit, such as `camera=()` or `geolocation=(self)`. It does not go through the other features for you.

The spelling has to be right as well. Features need a comma between them, and `self` has no quotes. An older header called `Feature-Policy` used semicolons and wrote `'self'` and `'none'` in quotes, so the two are easy to mix up. When a browser finds `camera=(); microphone=()` or `camera=('none')`, it ignores the whole header, and the scanner reports `weak`. The only semicolon that belongs there comes before `report-to`, as in `camera=();report-to=my-reports`. That extra part tells the browser where to send a report when a script tries to use the camera anyway.

**Why severity is LOW.** This only matters if (a) your site embeds third-party code, AND (b) that third-party gets compromised, AND (c) the third party would otherwise try to use these features. It is genuinely defence in depth, but it is several steps removed from the immediate attack surface.

## 4. The scoring rubric

So we have six headers. Each one has a severity (high, medium, low) that maps to a point value:

```
high   = 30 points each
medium = 15 points each
low    = 5 points each
```

The current rules table has two highs, two mediums, and two lows, so the most a site can earn is `2*30 + 2*15 + 2*5 = 100` points.

For each header, the scanner produces a finding:

- `ok` → earn the full point value for that rule
- `weak` → earn half points (the header is present but the value is broken)
- `missing` → earn zero

Then:

```
score = earned points * 100 / total points     (rounded, and .5 goes up)
```

The score becomes a grade by a standard letter-grade cutoff:

```
score >= 90 → A
score >= 80 → B
score >= 70 → C
score >= 60 → D
otherwise   → F
```

A rubric this simple has rough edges. Half points for `weak` is one of them. Take a site with five good headers that also sends `Referrer-Policy: unsafe-url`. It scores 98. Without that header it would be safer, but it would only score 95. A score is a summary, so always read the rows too.

Mozilla's HTTP Observatory and securityheaders.com also turn many small checks into one letter, and the Observatory inspired this project. The numbers are our own, though. The Observatory starts every site at 100, takes points off for each problem, and draws its lines elsewhere: a score of 65 is a D here and a B- there. Compare two sites with the same tool, not one site across two tools.

## 5. What this scanner does NOT do

Being clear about scope is important. This is a foundations project. It is **not**:

- **A crawler.** It scans exactly the URL you give it. One request. It does not follow links inside the page and grade every subpage.
- **A CSP analyser.** We only check that `Content-Security-Policy` exists and read its `frame-ancestors` directive. We do not look inside the value for `unsafe-inline`, wildcard sources, missing `default-src`, etc.
- **A vulnerability scanner.** It does not try to find SQL injection, XSS, open redirects, or any actual exploitable flaw. It only reports on missing defensive configuration.
- **An authority.** Real sites sometimes intentionally drop certain headers because they break a feature they need. A missing header is a signal worth investigating, not an automatic verdict.

When you want a fuller picture, graduate to:
- **Mozilla's HTTP Observatory** (`developer.mozilla.org/en-US/observatory`): deep CSP analysis, cookie checks, and a check that `http://` redirects to `https://` properly.
- **securityheaders.com**: similar idea, simpler UI.
- **`nmap` with the http-security-headers script**: for command line nerds.

## 6. Industry references

If you want to look these up yourself in official docs:

- **MDN** (developer.mozilla.org) has authoritative articles on each header. Search for the header name plus "MDN."
- **OWASP Secure Headers Project** (owasp.org/www-project-secure-headers) has the canonical list and recommended values.
- **RFC 6797** is the spec for HSTS. The **HTML Standard** (html.spec.whatwg.org) says what browsers do with X-Frame-Options, and has replaced the older RFC 7034. Reading specs is a useful skill even when the spec is boring.
- **CWE-693** "Protection Mechanism Failure" is the common-weakness ID for missing or misconfigured defensive headers.

## 7. Quick self check

You should be able to answer these before moving on to architecture:

1. What is the difference between an HTTP request and an HTTP response?
2. Where do headers sit in a response (relative to the status line and the body)?
3. Which header would have prevented SSL stripping at the coffee shop?
4. Which header would have prevented the clickjacking-style "delete repo" attack?
5. Why does the scanner report `weak` instead of `ok` when `X-Content-Type-Options` is present but its value is not literally `nosniff`?
6. What kind of attack does CSP defend against, and why does it not parse the CSP value deeply?
7. What is the grade for a site with score 75? What about 60? What about 59?

If any of these feel fuzzy, re-read the relevant section. The implementation in the next two files will make much more sense once these are solid.

## Next

Move on to **[02-ARCHITECTURE.md](./02-ARCHITECTURE.md)** for how the scanner is organised in code, or jump straight to **[03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md)** for the line-by-line walkthrough.
