# Core Security Concepts

This document explains the security concepts you'll encounter while building Portia. These aren't just definitions. We'll dig into why they matter and how they actually work in production systems.

## Secret Sprawl

### What It Is

Secret sprawl is the uncontrolled spread of credentials, API keys, tokens, and other sensitive values across source code, configuration files, CI/CD pipelines, chat logs, and documentation. Once a secret enters a git repository, it exists in every clone forever, even if the file is later deleted.

### Why It Matters

GitGuardian detected 12.8 million new secrets in public commits on GitHub in 2023. That number only covers the secrets they actively scan for. The real number is significantly higher.

**Uber, November 2016**
An engineer had posted an AWS access key to a private GitHub repository. Attackers got into that repo with passwords that had leaked in other breaches, found the key, and used it to access an S3 bucket containing 57 million rider and driver records (names, email addresses, phone numbers, and the license numbers of about 600,000 drivers). Uber paid the attackers $100,000 to delete the data and keep quiet, then paid $148 million in a settlement with all 50 US state attorneys general. The ID of a permanent AWS access key starts with `AKIA`, which Portia's `aws-access-key-id` rule detects (`internal/rules/builtin.go`).

**Samsung, March 2022**
The Lapsus$ group published 190GB of Samsung source code, including the code of bootloaders and TrustZone applets. GitGuardian scanned it and found 6,695 secrets, among them private keys and AWS credentials. About 90% were for Samsung's internal services, the rest for services such as AWS, GitHub, and Google. Everybody who downloaded the code got the secrets too, because they were embedded in it rather than injected at runtime.

**Twitter API keys in mobile apps, August 2022**
CloudSEK found 3,207 mobile apps that contained a valid key and secret for the Twitter API. 230 of them contained all four credentials, enough to take over the app's Twitter account. The report shows a fundamental problem: mobile apps ship compiled code to millions of devices, and any secrets in that code are extractable.

### How It Works

Secrets end up in code through three main paths:

**Development shortcuts**: A developer needs an API key to test a feature. They paste it into a config file, commit it, and plan to move it to environment variables later. They never do. The key sits in git history forever. Even deleting the file and committing the deletion doesn't help because `git log --all --full-history` still shows it.

**Copy-paste from documentation**: Cloud providers often show example commands with placeholder keys like `AKIAIOSFODNN7EXAMPLE`. Developers replace the placeholder with their real key, forget to revert, and commit the file.

**CI/CD configuration**: Secrets are set as environment variables in CI pipelines (GitHub Actions, CircleCI, Jenkins). When a developer copies a workflow file or exports a pipeline config, those values end up in version-controlled files. The CI provider holds them as well: in the breach that CircleCI disclosed in January 2023, the attacker copied the environment variables of customers and took the keys to decrypt them from a running process.

### Defense Strategies

Portia implements pre-commit scanning, which catches secrets before they enter git history. But scanning is just one layer:

1. **Pre-commit hooks** - Run Portia on staged files before every commit
2. **CI pipeline scanning** - Run Portia on every pull request as a required check
3. **Vault integration** - Use HashiCorp Vault, AWS Secrets Manager, or similar tools to inject secrets at runtime
4. **Environment variables** - Keep secrets out of code entirely. Reference `${API_KEY}` instead of pasting the key.
5. **Rotation** - Assume secrets will leak. Rotate them regularly so leaked keys expire quickly.

## Shannon Entropy

### What It Is

Shannon entropy (named after Claude Shannon, the father of information theory) measures the randomness of a string. It answers the question: "How surprised would I be by each character?" English text has low entropy (you can predict the next letter). An API key like `xK9mP2vL5nQ8jR3t` has high entropy (each character is unpredictable).

The formula: `H = -Σ p(x) * log₂(p(x))`

Where `p(x)` is the frequency of each character divided by the string length.

### Why It Matters

Regex alone isn't enough to detect all secrets. Some rules match structural patterns (`AKIA` prefix for AWS keys, `ghp_` prefix for GitHub tokens). But many secrets have no structural prefix. A password like `xK9mP2vL5nQ8jR3t` looks like random characters, and that randomness itself is the signal.

Human-readable text (variable names, comments, URLs) has entropy around 2.5-3.5 bits per character. Randomly generated secrets typically have entropy above 4.0. By computing entropy and comparing to a threshold, Portia can flag high-randomness strings that don't match any specific regex pattern.

### How It Works

The implementation is the `ShannonEntropy` function in `internal/rules/entropy.go`. It works in two steps:

**Step 1: Character frequency counting** - Count how many times each character appears. For `aabbcc`, the frequencies are: `a=2, b=2, c=2`. Each character has probability 2/6 = 0.333.

**Step 2: Entropy calculation** - For each unique character, compute `-p * log₂(p)` and sum them. For `aabbcc`: `-0.333 * log₂(0.333) * 3 unique chars = 1.585 bits`. For a random 20-character string with all unique characters: `-0.05 * log₂(0.05) * 20 = 4.322 bits`.

**Thresholds used in Portia:**
- `generic-password`, `command-password`, `url-password`, and `generic-secret`: 3.0 bits minimum. For the first three, 2.5 bits are enough if the value has at least 8 characters with a letter and a digit among them
- 27 rules for keys without a distinctive format, such as `generic-api-key` and `cloudflare-api-token`: 3.5 bits minimum
- The entropy scan, which looks for random strings of 20 or more characters that no rule covers: 4.5 bits for the base64 alphabet, 3.5 bits for hex
- The other 121 rules: none, because a format like `ghp_` plus 36 characters says enough

Rule thresholds are set in `internal/rules/builtin.go`, the ones of the entropy scan in `internal/engine/detector.go`. They filter out low-randomness false positives like `password = "password"` (2.75 bits).

### Common Pitfalls

**Low entropy doesn't mean safe.** The string `aaaaaaaaAAAAAAAA` has low entropy but could still be a valid API key for a poorly designed system. Entropy is one signal, not the only signal.

**People are not random.** `Summer2024` has two `m` and two `2`, which makes 2.92 bits. With a threshold of 3.0 for everything, the most common kind of password would be the one that Portia never reports. About two out of three passwords of 8 to 10 characters that are made of a word and a year are below that line. A lower threshold for everything is no way out: `password: "Password"` is a label, and it has 2.75 bits. The digit makes the difference, so only values with a letter and a digit get the lower one. The name of a field can have a digit too: in `password = password2`, the value is the variable of a form that asks for a new password twice. So a name like that has to reach 3.0 bits, and it has 2.95.

**The alphabet and the length set a ceiling.** Lowercase hex has 16 characters, so such a string never exceeds log₂(16) = 4 bits, however random it is. That is why the entropy scan asks less of hex than of base64. The same goes for length: 16 characters never exceed log₂(16) = 4 bits either, so a perfectly random 16-character password can never reach a 4.5-bit threshold. The generic rules catch it because its name gives it away.

**Measure the whole value.** It is tempting to strip a password down to letters and digits before measuring, since that is what most keys are made of. Symbols are where a strong password hides its randomness: `k#9$L!2@x^7&` has 3.58 bits, but only 2.58 without its symbols, which is below the threshold.

## Regular Expression-Based Detection

### What It Is

Most cloud providers and services use structured formats for their credentials. AWS access keys always start with `AKIA`, `ABIA`, `ACCA`, or `ASIA` followed by 16 uppercase alphanumeric characters. GitHub PATs start with `ghp_` followed by 36 alphanumeric characters. Stripe live keys start with `sk_live_`. These patterns are specific enough to match with regular expressions while having very low false positive rates.

### Why It Matters

Prefix-based detection works because cloud providers intentionally design their key formats to be identifiable. AWS uses prefixes such as `AKIA` to show what type of ID a value is, and tools can recognize leaked keys by them. GitHub changed their token format from random hex strings to prefixed tokens (`ghp_`, `gho_`, `ghs_`, `ghr_`) in 2021 to enable exactly this kind of scanning.

### How It Works

Each rule in `internal/rules/builtin.go` has four components that work together:

**Keywords** - Fast string matching that spares a rule the regex on about 99% of the chunks. If a chunk doesn't contain any of the keywords `AKIA`, `ABIA`, `ACCA`, or `ASIA`, there's no point running the AWS key regex against it. If one line of it does, there's no point in the other lines. This is a performance optimization, but it decides what is found: a prefix that is in the regex and missing from the keywords is never detected. See the functions MatchKeywords and HasKeyword in `internal/rules/registry.go`.

**Pattern** - The actual regex. For AWS keys: `\b((?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16})\b`. The `\b` word boundaries prevent matching substrings of longer tokens. The capture group `(...)` extracts just the secret portion. A closing `\b` only works for tokens made of letters and digits. A Google API key may end in `-`, and between `-` and a quote there is no word boundary, so such patterns end in `endOfKey` (`internal/rules/assignment.go`) instead.

**SecretGroup** - Which regex capture group contains the secret value. Group 0 is the entire match; group 1 is the first parenthesized group. Most rules use group 1 to extract the key without surrounding context.

**Allowlist** - Per-rule patterns that suppress known false positives. Few rules need one. `generic-secret` has one for the ARN of a secret at AWS, which says where a secret is kept, and `generic-token` has one for the `PublicKeyToken` in every reference to a .NET assembly, which is public. The entropy scan has one for minified files. `AKIAIOSFODNN7EXAMPLE`, the example key from the AWS documentation, is reported like a real key, because nothing about its format is wrong.

### 152 Rules Organized by Provider

Portia's builtin rules cover:
- **Cloud providers**: AWS (3), GCP (3), Azure (3), Alibaba Cloud (1), IBM Cloud (1), Cloudflare (2)
- **Source control**: GitHub (6), GitLab (3), Bitbucket (1)
- **Payment**: Stripe (4), Square (2), Razorpay (1), Braintree (1), Coinbase (1)
- **Communication**: Slack (4), Twilio (3), SendGrid (1), Discord (3), Telegram (1), Microsoft Teams (1), Intercom (1)
- **Email**: Mailchimp (1), Mailgun (1), Resend (1), Brevo (1), Postmark (1)
- **Infrastructure**: Heroku (1), DigitalOcean (3), Supabase (2), Confluent (1), Fly.io (1), Render (1), Vercel (1), Netlify (1), PlanetScale (3), Neon (1), Upstash (1), Turso (1)
- **Hosting/VPS**: Hetzner (1), Linode (1), Vultr (1)
- **AI/ML**: OpenAI (2), Anthropic (1), HuggingFace (1), Replicate (1), Groq (1), Perplexity (1)
- **CI/CD**: CircleCI (1), Buildkite (1)
- **Secrets management**: Vault (2), Doppler (2), 1Password (1)
- **Cryptographic**: SSH/PGP/PKCS8 keys (6), JWT (1), Age (1)
- **Package registries**: NPM (1), PyPI (1), RubyGems (1), Docker Hub (1)
- **Generic**: password (3: in an assignment, a command, or a URL), secret (1), api-key (1), token (1)
- **Connection strings**: PostgreSQL (1), MySQL (1), MongoDB (1), Redis (1), Firebase URL (1), Cloudinary (1)
- **Monitoring/Observability**: Datadog (1), New Relic (1), Grafana (2), Sentry (1), PostHog (1), Axiom (1), Dynatrace (1), Honeycomb (1), Elastic (1), Segment (1), Rollbar (1), Mixpanel (1), Amplitude (1)
- **Developer tools**: Figma (1), Linear (1), Postman (1), Algolia (1), Contentful (1), Snyk (1), SonarQube (1), Freshdesk (1), Zendesk (1)
- **Other**: Terraform (1), Shopify (4), Okta (1), LaunchDarkly (2), Infracost (1), Prefect (1), Pulumi (1), Databricks (1), HubSpot (1), PagerDuty (1), Atlassian (1), Facebook (1), Twitter (1), Firebase FCM (1), Mapbox (2)

## False Positive Reduction

### What It Is

A naive regex scanner produces hundreds or thousands of false positives: placeholder values, template variables, test fixtures, example keys from documentation. If the output is noisy, developers ignore it. False positive reduction is the set of techniques that make scanner output trustworthy enough to act on.

### Why It Matters

In 2023, researchers at North Carolina State University ran nine secret scanners against a benchmark of 818 repositories. For five of the nine, fewer than 7% of the alerts were real secrets. Noise kills action. If every other finding is a false positive, developers stop reading findings.

### How It Works

Portia filters in layers, at `internal/engine/filter.go` and `internal/engine/detector.go`:

**Layer 1: Keyword pre-filtering** (`internal/rules/registry.go` MatchKeywords)
Before running any regex, check which rules have one of their keywords in the chunk. A chunk without any of the 215 keywords is done at once, and in source code that is a fifth to a third of them. An average chunk is left with one or two of the 152 rules. In the chunks that are left, a rule only looks at the lines with one of its keywords. That loses nothing as long as every string a pattern can match contains one of them.

**Layer 2: Structural validation** (`internal/rules/assignment.go` and `internal/engine/detector.go` search)
A key with a prefix can stand anywhere. A password has no format, so the way it is written has to show that it is a value: in quotes, between two parameters of a connection string, in an XML element. An unquoted value with brackets in it is dropped if `IsCode` takes it for a call or a type, or `EndsCall` for the end of one. If the name is on another line, as in a Kubernetes manifest, the detector reads the line once on its own and once with that name.

**Layer 3: Placeholder detection** (`internal/engine/filter.go` IsPlaceholder)
Check the secret value against known placeholder patterns: `example`, `test`, `dummy`, `fake`, `placeholder`, `YOUR_API_KEY`, `xxxx...`, `****...`, `${VARIABLE}`, `{{TEMPLATE}}`, `TODO`, `CHANGEME`. These are defined in `internal/rules/registry.go` GlobalValueAllowlist. So is what a web framework asks of a password, as in Laravel's `'password' => 'required|string|min:8'`, the code that handles a route, as in `PasswordController@reset` and `passwords#edit`, and the next option of a command, as in `--password --region=eu-west-1`. A description in brackets is a placeholder too, such as `{your_password}`, `[YOUR-PASSWORD]`, and `<REPLACE_ME>`.

**Layer 4: Template and reference detection** (`internal/engine/filter.go` IsTemplated and IsReference)
Check if the value says where a secret is kept instead of being one. That is a template variable, such as `${ENV_VAR}`, `$ENV_VAR`, `%ENV_VAR%`, `{{handlebars}}`, `os.getenv(...)`, `process.env.X`, `System.getenv(...)`, `ENV[...]`, or `postgres://%s:%s@host/db`, or a command, such as `$(openssl rand -hex 16)`, or the variable between two strings in `"PWD='" + password + "'"`. Or it is a path, a URL, or a dotted name that ends in the name of a secret, such as `/run/secrets/db_password` and `settings.database.password`.

**Layer 5: Stopword filtering** (`internal/engine/filter.go` IsStopword)
Check if the secret, when split on delimiters (`_`, `-`, `.`, `/`), contains common programming words like `function`, `controller`, `database`, `config`, etc. The stopword list at `internal/engine/filter.go` has 700+ words. This catches false positives like `module_controller_factory` that regex might match as a generic token.

**Layer 6: Path allowlisting** (`internal/rules/registry.go` GlobalPathAllowlist)
Skip what tools download or generate, and what is not text: `go.mod`, `go.sum`, lock files such as `package-lock.json`, `yarn.lock`, and `uv.lock`, `node_modules/`, `vendor/`, `.git/`, build output in `build/`, `dist/`, `out/`, and `target/`, images, audio, video, and fonts. A directory scan does not even open them. The list applies below the directory you name: `portia scan ./dist` scans `dist/`.

On top of these, the `[allowlist]` section of the config file takes your own paths, values, and stopwords. It applies to every rule, and to what the general rules and the entropy scan would find inside of a value on it, such as the password in a database URL.

### Common Pitfall

The biggest mistake with false positive reduction: being too aggressive. If you filter out too many results, you'll miss real secrets, and nobody notices, because a missed secret looks exactly like a clean repository.

The stopword list shows how easily that happens. It only matches delimiter-split parts, not substrings, so `AKIAIOSFODNN7EXAMPLE` survives although it ends in a common word. That is not enough. `github_pat_...` starts with `github`, `sk_test_...` contains `test`, and many database URLs have a host or a database called `internal`, `cluster`, or `test`. A list applied to those would hide every GitHub fine-grained token there is. So the dictionary has two limits:

- Rules that match a fixed format skip it. The format is better evidence than the words in it.
- For the other rules, a part that switches between letters and digits like random text outweighs a dictionary word. `Kx92-node-Zp71mQ` is reported, `module_controller_factory` is not. The same goes for a digit together with a symbol, as in `Backup-Server-2024!`, because no identifier has both. In a value with a slash the dictionary word wins, because a URL often has a random ID in it.

The same goes for filters that look at the shape of a value. `Winter.2024` is built like `settings.password`, and `{xK9m;P2vL!5nQ8}` like `{your_password}`. A filter that drops every dotted name or everything in braces would hide both passwords. So a dotted name has to name a secret, and what is in braces has to read like a description, before Portia ignores it.

A list of paths can hide just as much. Terraform downloads its providers into `.terraform/providers/`, and nobody wants to scan those. But next to them, in `.terraform/terraform.tfstate`, it keeps the settings of the state backend, with the password if somebody put one there. So the path allowlist has the subdirectories of `.terraform/` on it, and not `.terraform/` itself.

Minified JavaScript is tempting to skip as well. To an entropy scan, the color tables in `d3.min.js` alone look like more than a hundred keys. But `app.min.js` is the file that a website serves to everyone, so a key in it is public already. The answer is not to skip the file but to skip the check that fails on it: the rules search minified files, and the entropy scan does not.

A lock file shows the opposite mistake. Every hash in a `uv.lock` looks like a secret to an entropy scan, so one missing file name on the path allowlist can bury a handful of real findings under thousands of false ones.

### Not Searched Is Not Clean

A filter drops something the scanner has seen. It is worse when the scanner never got to see it, because then there is nothing to be wrong about. These all end in an empty list of findings:

- a directory that the scanner is not allowed to read
- a zip archive with the whole source code in it
- a PowerShell script in UTF-16, where every letter is followed by a zero byte, so that no pattern matches
- a CI job that fetches only the latest commit and then scans "the history"

An empty list is what everyone hopes for, so nobody asks questions. A scanner has to bring up the gaps on its own. Portia reads what it can, such as UTF-16, and lists the rest as warnings, on stderr and in the report. The other half of the job is to stay quiet about what rarely matters, and to write down somewhere what that is. If every logo in a repository caused a warning, people would stop reading them, and the one about the archive would go unnoticed.

## HIBP k-Anonymity

### What It Is

Have I Been Pwned (HIBP) is Troy Hunt's database of billions of passwords and credentials from known data breaches. Portia can check whether a detected secret appears in any known breach. But sending the secret to an external API would defeat the purpose. k-Anonymity solves this: you send only 5 characters of the secret's SHA-1 hash, and the server returns all hashes that share that prefix. You check locally whether your full hash appears in the results.

### Why It Matters

If Portia finds `password = "P@ssw0rd123"` in your code, knowing that it turned up in known breaches adds urgency. A unique, randomly-generated password that hasn't been breached is less urgent than a commonly-used password that's in every credential stuffing wordlist.

The 2019 Collection #1 breach dump contained 773 million unique email addresses and 21 million unique passwords. The RockYou2021 list, posted to a hacker forum in 2021, has 8.4 billion entries. It is a word list for cracking passwords, and most of its entries have never been anybody's password. If your detected secret appears in these datasets, attackers already have it.

### How It Works

Implementation at `internal/hibp/client.go`:

1. **SHA-1 hash**: Compute `SHA-1(secret)`. For "P@ssw0rd123": `0f0d959bca569bf2b0a8bff3e2f1e88920ee7c5f`. You can check that with `printf 'P@ssw0rd123' | sha1sum`
2. **Prefix extraction**: Take the first 5 hex characters: `0f0d9`
3. **API query**: `GET https://api.pwnedpasswords.com/range/0f0d9`
4. **Response**: The API returns the suffix of every known hash that starts like this, with the number of times the password occurs in breaches. Portia sends the header `Add-Padding`, so the API fills up a shorter list with made-up entries until there are 800 to 1,000. They have the count 0. Otherwise the size of the encrypted response could tell an eavesdropper which prefix was asked for
5. **Local matching**: Check if the remaining 35 characters of your hash appear in the response

The API never sees the full hash, so it can't determine which password you're checking. This is the k-anonymity guarantee.

**LRU cache** (`internal/hibp/client.go`): The result of each lookup is kept in a 10,000-entry LRU cache under the full hash. A password that occurs in ten files is looked up once. Two passwords that only share a prefix are two lookups, since the client keeps the answer for one hash and not the whole list.

**Circuit breaker** (`internal/hibp/client.go`): Using Sony's gobreaker library, the client tracks API failures. After 5 failed lookups in a row, the circuit opens and lookups fail immediately for 60 seconds. Then one request may try again, and its result decides whether the circuit closes. Without it, a scan with 100 passwords would run into the same dead API 100 times. If the API answers 429 (too many requests), each of those lookups would take 6 seconds of waiting and retrying.

**Unknown is not clean**: A lookup that fails says nothing about the password, so Portia reports it as failed and never as "not found in breaches". Not every failure looks like one. A company proxy that blocks the API can answer with a web page and the status 200, and your hash is certainly not on that page. So the client checks what it got: every line has to be a hash and a count, and there have to be at least 800 of them. The same goes for a response that is cut off halfway. The hash may be in the part that is missing, so the client only trusts a response it has read to the end. And the question has to be right as well. A JSON file can spell `Kräuter24` as `Kr\u00e4uter24`, a Docker Compose file writes `$$` for every `$`, and in a database the next value can start right behind the password. Those texts have other hashes than the password. If the API does not know them, that says nothing, so it counts as a failed lookup too. Only Base64 is certain enough to undo: a Kubernetes Secret has `V2ludGVyMjAyNCE=` in it for `Winter2024!`, and Portia looks up both. It also looks up more than one text if the file leaves open what the password is. In `password: "bob:Winter2024!"`, it may be all of that or only what follows the colon.

### Common Pitfall

HIBP is designed for passwords, not API keys. A leaked AWS access key won't appear in password breach databases. HIBP checking is most useful for password-type findings and less useful for provider-specific tokens. Portia only looks up what the rules `generic-password`, `command-password`, `url-password`, and `generic-secret` find, skipping provider-specific tokens entirely.

## SARIF Output Format

### What It Is

SARIF (Static Analysis Results Interchange Format) is an OASIS standard (version 2.1.0) for expressing the output of static analysis tools. It's a JSON-based format that GitHub, Azure DevOps, GitLab, and other CI platforms can consume to display findings inline on pull requests.

### Why It Matters

Without SARIF, integrating a scanner into CI requires custom parsing logic for each tool's output format. With SARIF, you produce one JSON file and every major CI platform knows how to display it. GitHub Code Scanning, for example, accepts SARIF uploads and shows findings as annotations on the PR diff.

### How It Works

Portia's SARIF reporter at `internal/reporter/sarif.go` produces a v2.1.0 compliant document:

```json
{
  "version": "2.1.0",
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
  "runs": [{
    "tool": {
      "driver": {
        "name": "portia",
        "rules": [...]
      }
    },
    "results": [...]
  }]
}
```

Each finding maps to a SARIF `result` with:
- `ruleId` - The Portia rule ID (e.g., `aws-access-key-id`)
- `level` - Mapped from Portia severity (CRITICAL/HIGH = `error`, MEDIUM = `warning`, LOW = `note`)
- `message` - The finding description
- `locations` - File path and line number. The path is written as a URI, so `my file#1.py` becomes `my%20file%231.py`. Unescaped, everything after the `#` would not count as part of the file name
- `properties` - Portia-specific metadata (commit, entropy, HIBP result)

The secret is not in there, not even masked. SARIF files get uploaded and archived, and the rule, the file, and the line are enough to find it.

The warnings about a scan are not findings, and SARIF has a place of its own for them: `invocations` describes how the tool ran, and its `toolExecutionNotifications` hold what the tool had to say about that. A run without warnings has no `invocations`.

To upload to GitHub Code Scanning from a workflow, let GitHub's own action do it. The job needs the permission `security-events: write`:
```yaml
- run: portia scan --format sarif . > results.sarif
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: results.sarif
```

The action calls a REST endpoint that you can also use directly. It takes the file compressed with gzip and encoded as Base64, and it needs to know the commit and the branch:
```bash
portia scan --format sarif . > results.sarif
gzip -c results.sarif | base64 | tr -d '\n' > results.b64
gh api repos/{owner}/{repo}/code-scanning/sarifs \
  -F sarif=@results.b64 \
  -f commit_sha="$(git rev-parse HEAD)" \
  -f ref="refs/heads/$(git branch --show-current)"
```

`-F` reads the value from the file after the `@`. The similar `-f` would send the text `@results.b64`.
