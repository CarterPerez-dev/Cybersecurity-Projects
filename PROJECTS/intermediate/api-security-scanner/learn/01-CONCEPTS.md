# 01-CONCEPTS.md

# Core Security Concepts

This document explains the security concepts you'll encounter while building this project. These are not just definitions. We'll dig into why they matter and how they actually work.

## Rate Limiting

### What It Is

Rate limiting controls how many requests a client can make to your API in a given time window. It's like a bouncer at a club counting how many times someone tries to get in. If they're hammering the door 100 times per minute, something's wrong.

The concept is simple: track requests by some identifier (IP address, user ID, API key) and reject requests that exceed a threshold. A basic implementation might be "100 requests per minute per IP address." When request 101 comes in within that minute, you return HTTP 429 Too Many Requests.

### Why It Matters

Without rate limiting, a single attacker can take down your entire service. In 2016, about 100,000 devices, most of them infected with the Mirai malware, flooded the DNS provider Dyn with traffic. For hours, many people could not reach major sites like Twitter, Netflix, and Reddit, because the names of these sites no longer resolved. A limit per client does not stop a flood from that many sources on its own, but without a limit, a single client can be enough.

But it's not just about denial of service. Rate limiting also stops:
- **Credential stuffing** - attackers trying thousands of stolen passwords against your login endpoint
- **Data scraping** - competitors or bad actors pulling your entire product catalog through your API
- **Brute force attacks** - trying every possible value to crack passwords, API keys, or find valid user IDs
- **Cost attacks** - running up your AWS bill by triggering expensive operations repeatedly

In 2019, a computer science student published seven million Venmo transactions to warn people that strangers can see who pays whom. He had collected them from a public API that asked for no login. Venmo did limit the requests, to two per minute for each IP address, with 20 transactions in each answer. That slowed him down, but it did not stop a script that he ran from two addresses, on and off, for months. A limit also needs somebody who notices when a client keeps hitting it.

### How It Works

Look at how this project detects rate limiting in `_detect_rate_limiting` in `backend/scanners/rate_limit_scanner.py`. The core of it is a burst that ends as soon as the target stops answering the way it did before:

```python
response = normal                # what the target answers to a single request
requests_sent = 1
headers = self._find_rate_limit_headers(normal)

with suppress(ScanInconclusiveError):    # out of requests or time
    while response.status_code == normal.status_code:
        response = self.send_once("GET", "/")
        requests_sent += 1
        headers |= self._find_rate_limit_headers(response)
```

`send_once` sends a request without spacing and hands back whatever comes back, a 429 included. The other tests use `make_request`, which spaces requests out and waits when the target says 429. That is polite, but a scanner that keeps under every limit never finds one.

The headers follow patterns like `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`. They are a convention, not a standard. Early versions of an IETF draft (`draft-ietf-httpapi-ratelimit-headers`) used the same names without the `X-` prefix, and the scanner recognizes both spellings. The current version of the draft has two headers, `RateLimit-Policy` for the limit and `RateLimit` for what is left of it. The scanner reads neither of them yet.

The scanner distinguishes between four outcomes:
1. **Enforced** - a request got a 429. The limiter works, now the scanner tries to get around it
2. **Headers only** - the target announces a limit but answered more requests than that without refusing one
3. **Not reached** - the target announces a limit higher than the number of requests the scanner may send
4. **None** - no 429 and no headers. The finding says how many requests were sent in how many seconds, because a limit of 100 per minute looks exactly like no limit to a scanner that sends 50

Anything else gets no verdict. If the target switches from 200 to 503 during the burst, it may be a limiter that does not use 429 or a server that is falling over, and the scanner cannot tell which.

### Common Attacks

1. **IP header spoofing** - Many rate limiters trust headers like `X-Forwarded-For` to identify clients. Attackers rotate fake IP addresses in this header to bypass limits.

2. **Distributed attacks** - Use botnets or cloud providers to attack from many real IPs simultaneously, staying under per-IP limits while overwhelming the service overall.

3. **Endpoint variation bypass** - Some rate limiters count every spelling of a URL on its own. Try `/api/users`, `/api/users/`, `/api/users//`, `/api/users?dummy=1`, etc.

The scanner tests the first and the third in `_test_bypass_techniques`, right after the limiter has started to refuse requests. The hard part is not sending a spoofed request but knowing what a 200 means. A limiter that hands out one token per second lets one request through every second, disguised or not, and a scanner that takes that for a bypass reports a hole that does not exist. So `_test_technique` works in rounds of four requests, one disguised and three plain, in random order:

```python
while rounds_won < BYPASS_ROUNDS:
    disguised = random.randrange(ROUND_SIZE)
    refused = 0

    for position in range(ROUND_SIZE):
        if position != disguised:
            refused += self.send_once("GET", "/").status_code == 429
        elif not self._gets_through(technique, normal):
            return False

    rounds_won += refused == ROUND_SIZE - 1
```

A round counts if the disguised request was the only one that got through. If the disguise does nothing, that takes luck: the one served request could have been any of the four, so the chance is 1 in 4 at most. Winning four rounds by luck happens less than once in 250 attempts.

4. **Resource exhaustion without limits** - Even with rate limiting, if limits are too high (1000 requests/minute), an attacker can still cause damage. In 2019, a single regex in one of Cloudflare's own firewall rules used up the CPU of its servers on normal traffic and took the service down for 27 minutes - what a request costs matters as much as how many there are.

### Defense Strategies

Implement rate limiting at multiple layers. This project shows how to detect it, but here's how to build it:

**Layer 1: Edge/CDN level**
Use Cloudflare, AWS WAF, or similar to block obvious abuse before it hits your infrastructure. This is cheap and fast because it happens at edge locations.

**Layer 2: API gateway**
Kong, AWS API Gateway, or nginx can enforce rate limits per IP, per API key, or per user. This catches most abuse.

**Layer 3: Application level**
The backend in this project uses SlowAPI. All routes share one limiter, which keeps a counter for every client and route (`backend/core/rate_limit.py`):
```python
limiter = Limiter(key_func=identify_client, key_style="endpoint")
```

Each route gets a limit of its own (`backend/routes/auth.py`):
```python
@router.post("/register", ...)
@limiter.limit(settings.API_RATE_LIMIT_REGISTER)  # "15/minute" from config
def register(request: Request, ...):
    return AuthService.register_user(db, user_data)
```

`key_style="endpoint"` decides what is counted: requests to a route. By default SlowAPI counts requests to a path, and then `/scans/1` and `/scans/2` have a counter each. Somebody who tries one ID after the other asks for every path once and never reaches a limit. That is the IDOR enumeration further down in this document, and such a limit does not even slow it down.

`identify_client` decides who is counted. It starts with the address of whoever opened the connection. Behind a reverse proxy that is the proxy, for every client, so one attacker who uses up the login limit locks everybody out. The proxy therefore passes the real address on in `X-Forwarded-For`, and the application has to know which senders of that header it may believe. The compose files name them in `FORWARDED_ALLOW_IPS`: the private networks nginx connects from, and nobody else.

With IPv6 an address is not a client either. A single customer gets a network of 2^64 addresses or more, and could send every request from a new one. `identify_client` therefore counts the `/64` network:
```python
IPV6_CLIENT_PREFIX = 64

return str(IPv6Network((address, IPV6_CLIENT_PREFIX), strict=False))
```

**Critical defenses:**
- Don't trust client-provided headers like `X-Forwarded-For` without validation, only believe them from your own proxy
- Use multiple identifiers - IP, user ID, API key combined
- Implement exponential backoff - longer lockouts for repeated violations
- Return `Retry-After` header telling clients when to try again
- Log rate limit violations for security monitoring

## Broken Authentication

### What It Is

Authentication proves who you are. When it's broken, attackers can bypass it, impersonate users, or access systems without valid credentials. This is OWASP API2:2023 - Broken Authentication.

Common authentication mechanisms for APIs:
- **Session tokens** - server generates a token, stores it, validates on each request
- **JWT tokens** - server signs a token, client sends it back, server verifies signature
- **API keys** - long-lived secrets that identify applications
- **OAuth 2.0** - delegated authorization with access tokens

This project focuses on JWT because it's widely used and frequently misconfigured.

### Why It Matters

In the 2020 SolarWinds attack, a backdoored update let the attackers into customer networks. In some of them they then stole the key that signs SAML login tokens and made their own tokens for any user they wanted. Cloud services like Microsoft 365 accepted these, because the signature was valid.

In 2018, a vulnerability in Facebook's "View As" feature let attackers steal access tokens for about 30 million users. The tokens worked because they were real: the feature shows you your own profile as somebody else sees it, and by mistake it handed out a token for that other person.

Broken authentication is ranked #2 in OWASP's API Top 10 because it's both common and devastating. Bypass authentication and you often get full access to user data, admin functions, and internal systems.

### How It Works

JWT (JSON Web Token) has three parts separated by periods:
```
header.payload.signature
```

Example:
```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIn0.signature_here
```

Decode the header (base64):
```json
{"alg": "HS256", "typ": "JWT"}
```

Decode the payload:
```json
{"sub": "user@example.com"}
```

The signature proves the token wasn't tampered with. It's created by:
```
HMACSHA256(
  base64UrlEncode(header) + "." + base64UrlEncode(payload),
  secret
)
```

Proper validation must:
1. Verify the signature using the server's secret key
2. Check the algorithm is what you expect (HS256, RS256, etc)
3. Validate expiration time if present
4. Reject tokens with the "none" algorithm

Look at how this project validates tokens in `decode_token` in `backend/core/security.py`:
```python
def decode_token(token: str) -> dict[str, str]:
    """
    Decode and verify a JWT token
    """
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM]  # Explicitly specify allowed algorithms
        )
        return payload
    except jwt.InvalidTokenError as e:
        raise ValueError(f"Invalid token: {str(e)}") from e
```

### Common Attacks

1. **None algorithm attack** - JWT supports an algorithm called "none" which means "no signature required." Some libraries accept these tokens even though they're unsigned. The scanner tests this in `_test_none_algorithm` in `auth_scanner.py`:

```python
def _test_none_algorithm(self) -> dict[str, Any]:
    """
    Test if server accepts JWT with 'none' algorithm
    """
    header, payload, signature = self.auth_token.split(".")

    none_variants = AuthPayloads.get_jwt_none_variants()  # none, None, NONE, nOnE, ...

    for variant in none_variants:
        malicious_header = self._base64url_encode(
            json.dumps({"alg": variant, "typ": "JWT"}).encode()
        )
        malicious_token = f"{malicious_header}.{payload}."  # No signature

        response = self._request_with_token(malicious_token)

        if self.is_success(response):
            return {"vulnerable": True, "algorithm_variant": variant, ...}
```

Before that, `_test_jwt_vulnerabilities` sends the token exactly as the user supplied it. If the target refuses even that one, because it has expired for example, refusing the forged ones proves nothing and the test ends without a verdict.

2. **Missing authentication** - Endpoints that should require auth don't check for it. Test in `_test_missing_authentication`:
```python
def _test_missing_authentication(self) -> dict[str, Any]:
    """
    Test if endpoint requires authentication
    """
    # None removes the header that the session would send
    response = self.make_request("GET", "/", headers={"Authorization": None})

    if self.is_success(response):
        return {"vulnerable": True, "description": "Endpoint accessible without authentication", ...}

    if response.status_code in (401, 403) or self._is_login_page(response):
        return {"vulnerable": False, "description": "Endpoint properly requires authentication", ...}

    raise ScanInconclusiveError(...)
```

The last line matters as much as the first check. A 404 or a 500 is neither open nor protected, and calling it safe would tell someone with a typo in the URL that their API is fine.

A redirect is the reason for the two helpers. Many applications answer a visitor without a session with a redirect to their login page, and that page has status 200. `is_success` therefore only counts a success of the requested address itself, and `_is_login_page` recognizes the redirect to a login page as the refusal it is.

3. **Weak secret keys** - If the JWT secret is weak ("secret", "password", company name), attackers can brute force it and forge valid tokens. Tools like hashcat can try millions of secrets per second, and they never have to ask the server: the token contains both the signed text and the signature. `_test_weak_secret` does the same with a short list:

```python
signed, _, signature = self.auth_token.rpartition(".")

for secret in AuthPayloads.WEAK_JWT_SECRETS:
    expected = hmac.digest(secret.encode(), signed.encode(), HMAC_DIGESTS[algorithm])

    if self._base64url_encode(expected) == signature:
        return {"vulnerable": True, "vulnerability_type": "Weak Signing Secret", "secret": secret, ...}
```

The list in `scanners/payloads.py` holds common words and the example secrets of a few documentations. A clean result means that the secret is none of those. It does not mean that the secret is strong.

4. **Algorithm confusion** - Server expects RS256 (asymmetric) but accepts HS256 (symmetric). Attacker uses the public key as the HMAC secret to forge tokens.

### Defense Strategies

The project implements proper JWT validation. Here's what to do:

**Token creation** (`create_access_token` in `core/security.py`):
```python
def create_access_token(data: dict[str, str], expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()

    expire = datetime.now(UTC) + (expires_delta or timedelta(minutes=1440))
    to_encode.update({"exp": expire})

    encoded_jwt = jwt.encode(
        to_encode,
        settings.SECRET_KEY,  # Must be cryptographically random, 256+ bits
        algorithm=settings.ALGORITHM  # "HS256"
    )
    return encoded_jwt
```

The settings refuse a `SECRET_KEY` that is shorter than 32 characters or still an example value, so the backend does not start with a guessable one (`reject_guessable_key` in `config.py`).

**Token validation** - Happens in `get_current_user` in `core/dependencies.py`:
```python
def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
) -> UserResponse:
    try:
        payload = decode_token(credentials.credentials)
        user_id = int(payload.get("sub", ""))  # ValueError if there is no ID

        user = UserRepository.get_by_id(db, user_id)
        if not user or user.email != payload.get("email"):
            raise HTTPException(status_code=401, detail="User not found")

        if not user.is_active:
            raise HTTPException(status_code=401, detail="Account is inactive")

        return UserResponse.model_validate(user)

    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")
```

The signature proves that the token was issued here, not that its owner still has access. That is what the two database checks are for: they lock a deleted or deactivated account out at once instead of when the token expires.

It also matters what the token names, because neither an address nor an ID belongs to the same account forever. An address can be used for a new account once the old one is deleted. An ID goes to somebody else when the database is made anew or restored from a backup, because the count of the IDs goes back as well. A token that names only one of the two would then open the account of a stranger. This one names both, and both have to fit.

**Critical defenses:**
- Use a strong random secret (generate with `openssl rand -hex 32`)
- Explicitly specify allowed algorithms, reject "none"
- Verify signatures before trusting payload data
- Implement token expiration and check it
- Require authentication on all sensitive endpoints
- Use short-lived access tokens (15 minutes) with refresh tokens

### Common Pitfalls

**Mistake 1: Trusting unverified tokens**
```python
# Bad - decodes without verifying signature
import base64, json
header, payload, sig = token.split(".")
data = json.loads(base64.b64decode(payload))
user_id = data["user_id"]  # Attacker controlled!

# Good - verifies signature first
payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
user_id = payload["user_id"]  # Safe to use
```

**Mistake 2: Not checking expiration**
```python
# Bad - no expiration check
payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"], options={"verify_exp": False})

# Good - validates expiration
payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])  # verify_exp=True by default
```

## SQL Injection

### What It Is

SQL injection happens when you put untrusted data directly into SQL queries without proper escaping. The attacker sends malicious input that changes the query's logic.

Example vulnerable code:
```python
query = f"SELECT * FROM users WHERE email = '{email}'"
```

If the attacker sends `email = "admin'--"`, the query becomes:
```sql
SELECT * FROM users WHERE email = 'admin'--'
```

The `--` comments out the rest, changing a lookup into a bypass.

### Why It Matters

SQL injection has been in the OWASP Top 10 for two decades, yet it still causes breaches. In 2023, a criminal group used a SQL injection in the file transfer software MOVEit (CVE-2023-34362) to steal data from more than 2,000 organizations.

In 2015, a SQL injection in three old web pages of the British phone company TalkTalk exposed the personal data of more than 150,000 customers. The UK's data protection authority fined the company £400,000 and pointed out that this attack had been well understood for more than ten years.

Modern frameworks have made SQLi less common, but it still shows up when developers:
- Concatenate user input into queries
- Misuse ORM raw query features
- Build dynamic SQL from user-controlled data
- Trust input from internal sources (still needs validation)

### How It Works

There are three main types of SQL injection that this project detects:

**1. Error-based SQLi** - Trigger database errors that leak information

The scanner sends payloads like `' OR '1'='1` and checks if database error messages appear in the response (`_test_error_based_sqli` in `sqli_scanner.py`):

```python
def _test_error_based_sqli(self) -> dict[str, Any]:
    """
    Test for error based SQL injection
    """
    error_signatures = SQLiPayloads.get_error_signatures()  # MySQL, Postgres, MSSQL, Oracle
    basic_payloads = SQLiPayloads.BASIC_AUTHENTICATION_BYPASS

    for payload, response in self._answers_to(basic_payloads):
        response_text_lower = response.text.lower()

        # Look for database error signatures
        for db_type, signatures in error_signatures.items():
            for signature in signatures:
                if signature in response_text_lower:
                    return {
                        "vulnerable": True,
                        "database_type": db_type,
                        "payload": payload,
                        "error_signature": signature
                    }
```

`_answers_to` puts one payload after the other into a query parameter of the target and yields the answers. The parameter is the first one in the URL you scan, so for `/find?user=7&sort=asc` it is `user` and `sort` stays as it is. A URL without parameters gets `id`. A firewall may drop some of the payloads on the way. Those are counted, and if nothing else turns up, the test ends without a verdict instead of calling the target safe.

Error signatures are defined in `SQLiPayloads` in `scanners/payloads.py`:
```python
ERROR_SIGNATURES = {
    "mysql": ["sql syntax", "mysql_fetch", "mysql error"],
    "postgres": ["postgresql", "pg_query", "error: syntax error"],
    "mssql": ["sqlserver jdbc driver", "sqlexception"],
    "oracle": ["ora-", "oracle.jdbc", "pl/sql"],
}
```

**2. Boolean-based blind SQLi** - No errors shown, but responses differ for true vs false conditions

Send queries with conditions that are always true (`1=1`) vs always false (`1=2`) and compare response lengths:

```python
def _test_boolean_based_sqli(self, normal: requests.Response) -> dict[str, Any]:
    """
    Test for boolean based blind SQL injection
    """
    # True conditions: 1' AND 1=1--
    true_payloads = [p for p in boolean_payloads if "AND '1'='1" in p or "AND 1=1" in p]
    # False conditions: 1' AND 1=2--
    false_payloads = [p for p in boolean_payloads if "AND '1'='2" in p or "AND 1=2" in p]

    true_lengths = [len(r.text) for _, r in self._answers_to(true_payloads)]
    false_lengths = [len(r.text) for _, r in self._answers_to(false_payloads)]

    avg_true = statistics.mean(true_lengths)
    avg_false = statistics.mean(false_lengths)
    length_diff = abs(avg_true - avg_false)

    if length_diff > 100:  # Significant difference
        return {"vulnerable": True, "length_difference": length_diff}
```

**3. Time-based blind SQLi** - Force the database to delay, measure response time

Payloads like `'; SELECT SLEEP(5)--` make the database pause. If the response takes 5+ seconds, it's vulnerable:

```python
def _test_time_based_sqli(self, delay_seconds: int = 5) -> dict[str, Any]:
    """
    Test for time based blind SQL injection
    Uses baseline timing comparison with statistical analysis
    """
    # Establish normal response time
    baseline_mean, baseline_stdev = self.get_baseline_timing("/")
    expected_delay_time = baseline_mean + delay_seconds

    delay_payloads = {
        "mysql": [p for p in all_time_payloads if "SLEEP" in p],
        "postgres": [p for p in all_time_payloads if "pg_sleep" in p],
        "mssql": [p for p in all_time_payloads if "WAITFOR" in p],
    }

    for db_type, payloads in delay_payloads.items():
        for payload in payloads:
            delay_times = self._measure_delays(
                payload,
                delay_seconds,
                needed=expected_delay_time - 1,  # Within 1 second of expected
            )

            if delay_times:
                avg_delay = statistics.mean(delay_times)
                return {"vulnerable": True, "database_type": db_type, "response_time": f"{avg_delay:.3f}s"}
```

`_measure_delays` sends the payload, then the same payload with a delay of zero, then the first one again, and gives up as soon as an answer does not fit. Slow, fast, slow is what a database does that runs the payload, and hardly anything else. A server that has a bad moment is slow once. A page that searches for whatever you send it is slow all three times. So is a firewall that swallows every request with `SLEEP` in it and leaves the scanner waiting, and that one is not a finding but a reason to end without a verdict.

### Common Attacks

The payloads are fixed lists in `SQLiPayloads` in `scanners/payloads.py`. The scanner sends the first list below and those with boolean and time-based payloads. The other two are there to read: a `DROP TABLE` has no place in a scan, and `UNION` payloads have to fit the query of the target.

1. **Authentication bypass** (`BASIC_AUTHENTICATION_BYPASS`):
```python
BASIC_AUTHENTICATION_BYPASS = [
    "' OR '1'='1",        # Makes WHERE clause always true
    "' OR 1=1--",         # Comments out rest of query
    "admin'--",           # Logs in as admin by ending query early
    ") or '1'='1--",      # Escapes parentheses in complex queries
]
```

2. **Union-based extraction** (`UNION_BASED`):
```python
UNION_BASED = [
    "' UNION SELECT NULL--",                    # Find column count
    "' UNION SELECT username,password FROM users--",  # Extract data
    "' UNION SELECT NULL,version()--",          # Get database version
]
```

3. **Stacked queries** (`STACKED_QUERIES`):
```python
STACKED_QUERIES = [
    "'; DROP TABLE users--",                    # Delete data
    "'; INSERT INTO users VALUES('hacker','password')--",  # Add accounts
    "'; EXEC xp_cmdshell('whoami')--",         # Run OS commands (MSSQL)
]
```

### Defense Strategies

Never concatenate user input into SQL queries. Use parameterized queries (prepared statements) that treat data as data, not code.

**Vulnerable code:**
```python
# BAD - string concatenation
email = request.get("email")
query = f"SELECT * FROM users WHERE email = '{email}'"
result = db.execute(query)
```

**Safe code with SQLAlchemy:**
```python
# GOOD - parameterized query
email = request.get("email")
result = db.query(User).filter(User.email == email).first()

# SQLAlchemy generates safe SQL:
# SELECT * FROM users WHERE email = :email_1
# Parameters: {'email_1': 'user@example.com'}
```

This project uses the repository pattern to keep SQL safe. Look at `get_by_email` in `repositories/user_repository.py`:
```python
@staticmethod
def get_by_email(db: Session, email: str) -> User | None:
    """
    Get user by email address
    """
    return db.query(User).filter(User.email == email).first()
```

SQLAlchemy's `.filter(User.email == email)` creates a parameterized query automatically. The email value is passed separately from the SQL string, so it can't inject code.

**Critical defenses:**
- Use ORMs like SQLAlchemy, Django ORM, or Prisma
- When raw SQL is necessary, use parameterized queries
- Validate input types (if expecting int, convert to int and catch errors)
- Use least privilege database accounts (don't connect as admin)
- Disable error messages in production (don't leak database details)

### Common Pitfalls

**Mistake 1: Using ORM raw() incorrectly**
```python
# Bad - raw SQL with concatenation
email = request.get("email")
query = f"SELECT * FROM users WHERE email = '{email}'"
result = db.session.execute(text(query))  # Still vulnerable!

# Good - raw SQL with parameters
result = db.session.execute(
    text("SELECT * FROM users WHERE email = :email"),
    {"email": email}
)
```

**Mistake 2: Trusting "internal" data**
```python
# Bad - assumes data from another service is safe
external_api_result = fetch_from_partner()
user_id = external_api_result["user_id"]
query = f"SELECT * FROM orders WHERE user_id = {user_id}"  # Can still be exploited
```

## IDOR/BOLA (Broken Object Level Authorization)

### What It Is

IDOR (Insecure Direct Object Reference) and BOLA (Broken Object Level Authorization) are the same thing. OWASP's API Top 10 2023 calls it BOLA and ranks it #1.

The vulnerability: your API lets users access objects by ID, but doesn't check if that user should have access to that specific object.

Example:
```
GET /api/users/123/orders
```

The API checks if you're authenticated (you have a valid token), but doesn't check if user 123 is YOU. So you can change the ID to 124, 125, 126 and view other users' orders.

### Why It Matters

IDOR is ranked #1 in OWASP API Security Top 10 2023 because it's everywhere and easy to exploit. No special tools needed, just change a number in the URL.

Real breaches:
- **USPS (2018)** - Anyone logged in to usps.com could query an API for the account details of 60 million other users, such as email address, street address, and phone number
- **T-Mobile (2022)** - Misconfigured permissions let an attacker query an API for the data of 37 million customer accounts
- **Parler (2021)** - Sequential post IDs let researchers download the entire platform (70TB) by incrementing IDs

The damage isn't just data exposure. In 2019, researchers found IDORs in the APIs of two makers of smart car alarms, Viper and Pandora. With another customer's ID in a request they could take over that account, then follow the car on a map and unlock it. Up to 3 million vehicles were affected.

### How It Works

The scanner tests two patterns:

**1. ID enumeration** - Sequential or predictable IDs make it easy to guess valid values

First find out which IDs the API uses and which ones it shows to you (`_extract_ids_from_response` in `idor_scanner.py`):

```python
def _extract_ids_from_response(self) -> list[Any]:
    """
    Extract potential IDs from API response
    """
    response_text = self.get_successful_response().text

    # Look for UUIDs: a1b2c3d4-1234-5678-9abc-def012345678
    uuid_pattern = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    uuids = re.findall(uuid_pattern, response_text, re.IGNORECASE)

    # Look for numeric IDs: "id": 123
    numeric_id_pattern = r'"id"\s*:\s*(\d+)'
    numeric_ids = re.findall(numeric_id_pattern, response_text)

    return [*uuids, *map(int, numeric_ids)]
```

`get_successful_response` ends the test without a verdict if the target answers anything but a success. An expired token leads to a 401 and no IDs, and that is no proof of working authorization.

Then ask for objects it did not show to you. Their IDs come from a fixed list, the scanner does not derive them from the ones it found (`_test_numeric_id_manipulation`):

```python
def _test_numeric_id_manipulation(self, extracted_ids: list[Any]) -> dict[str, Any]:
    """
    Test numeric ID manipulation for IDOR
    """
    numeric_ids = [id_val for id_val in extracted_ids if isinstance(id_val, int)]

    # Common patterns: 0, -1, 1, 2, 9999, ... without the IDs the user was shown
    test_ids = [
        test_id for test_id in IDORPayloads.NUMERIC_ID_MANIPULATIONS
        if test_id not in numeric_ids
    ]

    accessible_unauthorized = self._request_objects(test_ids)  # 200, should be 403 or 404

    if accessible_unauthorized:
        return {"vulnerable": True, "unauthorized_access": accessible_unauthorized}
```

The IDs go below the URL you scan, so `/api/orders` leads to `/api/orders/9999`. If that URL already names a single object, like `/api/orders/1041`, the scanner steps up to `/api/orders` first (`_step_up_to_collection`).

**2. Predictable patterns** - Sequential IDs reveal total count and enable scraping

If you get IDs `[100, 101, 102]` when making requests, you know there are at least 102 objects and you can enumerate all of them.

```python
def _test_predictable_id_patterns(self, extracted_ids: list[Any]) -> dict[str, Any]:
    """
    Test if IDs follow predictable patterns
    """
    numeric_ids = [id_val for id_val in extracted_ids if isinstance(id_val, int)]

    if len(numeric_ids) >= 2 and abs(numeric_ids[1] - numeric_ids[0]) == 1:
        return {
            "vulnerable": True,
            "pattern_type": "Sequential IDs",
            "id_difference": 1,
        }
```

### Common Attacks

Attack payloads in `IDORPayloads` in `scanners/payloads.py`:

1. **Numeric ID manipulation**:
```python
NUMERIC_ID_MANIPULATIONS = [
    0,        # First record
    -1,       # May wrap to last record
    1,        # Common starting ID
    9999,     # Try common ranges
    999999,   # Higher ranges
]
```

2. **String ID manipulation**:
```python
STRING_ID_MANIPULATIONS = [
    "admin",               # Privileged accounts
    "root",
    "test",
    "../../../etc/passwd", # Path traversal attempts
]
```

3. **UUID guessing** - While UUIDs are random, poor implementations might:
- Use predictable seeds
- Accept all-zeros or all-ones UUIDs
- Not validate UUID format

### Defense Strategies

The fix is simple conceptually: check authorization before returning data. But you must do it on every single endpoint.

**Vulnerable code:**
```python
@router.get("/api/documents/{doc_id}")
async def get_document(doc_id: int, user: User = Depends(get_current_user)):
    document = db.query(Document).filter(Document.id == doc_id).first()
    return document  # IDOR vulnerability - didn't check ownership
```

**Fixed code:**
```python
@router.get("/api/documents/{doc_id}")
async def get_document(doc_id: int, user: User = Depends(get_current_user)):
    document = db.query(Document).filter(
        Document.id == doc_id,
        Document.owner_id == user.id  # Authorization check
    ).first()

    if not document:
        raise HTTPException(status_code=404, detail="Document not found")

    return document
```

This project does the same with its scans. The owner is part of the query, in `get_by_id` in `repositories/scan_repository.py`:

```python
@staticmethod
def get_by_id(db: Session, scan_id: int, user_id: int) -> Scan | None:
    return (
        db.query(Scan)
        .options(joinedload(Scan.test_results))
        .filter(Scan.id == scan_id, Scan.user_id == user_id)  # Authorization check
        .first()
    )
```

`user_id` has no default, so nobody can call this and forget to say who is asking. For `get_scan_by_id` in `services/scan_service.py`, the scan of somebody else and a scan that does not exist are the same thing:

```python
scan = ScanRepository.get_by_id(db, scan_id, user_id)

if not scan:
    raise HTTPException(status_code=404, detail=SCAN_NOT_FOUND)
```

With a 403 for the first and a 404 for the second, the answers would tell anybody with an account which IDs are in use. `delete` and `get_by_user` ask for the owner as well, and `tests/test_scan_access.py` tries all three with two accounts. It takes two: with a single one, the application looks the same whether the check is there or not.

**Critical defenses:**
- Check object ownership on every access
- Use UUIDs instead of sequential integers (but still check authorization!)
- Implement row-level security in your database
- Return 404 for unauthorized access (don't leak existence with 403)
- Log suspicious access patterns (trying many IDs rapidly)

### Common Pitfalls

**Mistake 1: Checking auth only on writes**
```python
# Bad - checks auth for POST but not GET
@router.post("/api/orders/{order_id}/cancel")
async def cancel_order(order_id: int, user: User = Depends()):
    order = db.get(Order, order_id)
    if order.user_id != user.id:  # Auth check here
        raise HTTPException(403)
    order.status = "cancelled"

@router.get("/api/orders/{order_id}")
async def get_order(order_id: int):
    return db.get(Order, order_id)  # No auth check - vulnerable
```

**Mistake 2: Trusting UUIDs**
```python
# Bad - assumes UUID means authorization not needed
@router.get("/api/documents/{doc_uuid}")
async def get_document(doc_uuid: str):
    return db.query(Document).filter(Document.uuid == doc_uuid).first()
    # Still vulnerable! UUIDs are hard to guess but not impossible

# Good - check authorization even with UUIDs
@router.get("/api/documents/{doc_uuid}")
async def get_document(doc_uuid: str, user: User = Depends()):
    doc = db.query(Document).filter(
        Document.uuid == doc_uuid,
        Document.owner_id == user.id
    ).first()
    if not doc:
        raise HTTPException(404)
    return doc
```

## How These Concepts Relate

These vulnerabilities often appear together and compound each other:

```
No Rate Limiting
    ↓
  enables
    ↓
Rapid IDOR Enumeration
    ↓
 combined with
    ↓
Broken Authentication
    ↓
  allows
    ↓
SQL Injection Exploitation
    ↓
   results in
    ↓
Complete Data Breach
```

For example, an API with weak rate limiting allows an attacker to:
1. Enumerate user IDs rapidly (IDOR)
2. Try stolen passwords against each ID (broken auth)
3. Once logged in, inject SQL to dump the entire database

Defense requires addressing all layers.

## Industry Standards and Frameworks

### OWASP Top 10

The scanner has tests for three of the ten risks in the OWASP API Security Top 10 2023:

- **API1:2023 Broken Object Level Authorization** - IDOR scanner (`idor_scanner.py`) detects missing authorization checks
- **API2:2023 Broken Authentication** - Auth scanner (`auth_scanner.py`) tests JWT vulnerabilities, missing auth, weak tokens
- **API4:2023 Unrestricted Resource Consumption** - Rate limit scanner (`rate_limit_scanner.py`) detects missing or bypassable rate limits

SQL injection is not on that list. The edition of 2019 had it as API8:2019 Injection, and the OWASP Top 10 for web applications names injection to this day. For the other seven risks there is no test. A clean result says nothing about them, a misconfigured server (API8:2023) for example goes unnoticed.

### MITRE ATT&CK

Relevant techniques:

- **T1190** - Exploit Public-Facing Application - All these vulnerabilities apply to public APIs
- **T1110** - Brute Force - Rate limiting prevents credential stuffing and brute force attacks
- **T1212** - Exploitation for Credential Access - SQL injection can extract credentials
- **T1078** - Valid Accounts - Authentication bypass provides attacker with valid access

### CWE

Common weakness enumerations covered:

- **CWE-89** - SQL Injection - Tested by `sqli_scanner.py` with error-based, boolean blind, and time-based techniques
- **CWE-287** - Improper Authentication - Auth scanner detects missing or broken authentication
- **CWE-639** - Authorization Bypass Through User-Controlled Key - IDOR scanner finds object-level authorization issues
- **CWE-770** - Allocation of Resources Without Limits - Rate limit scanner detects unrestricted resource consumption

## Real World Examples

### Case Study 1: The Parler Data Scrape (2021)

What happened: After Parler was removed from app stores, researchers downloaded the entire platform's content - 70TB including deleted posts, user data, and metadata with GPS coordinates.

How the attack worked:
1. Parler used sequential post IDs
2. No rate limiting on the API
3. No authentication required to view public posts
4. Researchers wrote a script that counted through the IDs and collected the address of every public post
5. They downloaded everything, including "deleted" posts that weren't actually deleted

What defenses failed:
- IDOR: Sequential IDs made enumeration trivial
- Rate limiting: Could make millions of requests without throttling
- Data retention: Deleted posts remained accessible

How this could have been prevented:
- Use UUIDs for post IDs (makes enumeration harder but not impossible)
- Require authentication for API access
- Implement aggressive rate limiting (100 posts per hour per IP)
- Actually delete data when users delete it
- Log and alert on unusual access patterns

### Case Study 2: T-Mobile API Breach (2022)

What happened: Attackers exploited an API endpoint to access data on 37 million customers, including names, addresses, and phone numbers.

How the attack worked:
1. A human error left the permissions of an API misconfigured
2. An attacker could therefore send it queries and got customer data back
3. This began around November 25, 2022, and T-Mobile noticed it on January 5, 2023

The FCC, the US regulator that investigated the breach, does not say what the queries looked like or whether there was a rate limit.

What defenses failed:
- Authorization: The API answered somebody who had no right to the data
- Monitoring: It took six weeks to notice that the data of 37 million accounts was leaving

How this could have been prevented:
- Check authorization: `if customer.id != current_user.id: return 404`
- Implement proper rate limiting (10 requests/minute per authenticated user)
- Raise an alarm when one client reads far more customer records than it needs
- Require multi-factor authentication for sensitive data access
- Use database row-level security as defense in depth

## Testing Your Understanding

Before moving to the architecture, make sure you can answer:

1. Why doesn't using UUIDs instead of sequential IDs completely fix IDOR vulnerabilities?
2. What's the difference between detecting rate limiting headers and detecting active enforcement?
3. How can time-based blind SQL injection work even when you can't see database errors or response differences?
4. Why must JWT signature validation explicitly reject the "none" algorithm?

If these questions feel unclear, re-read the relevant sections. The implementation will make more sense once these fundamentals click.

## Further Reading

**Essential:**
- OWASP API Security Top 10 2023 - Full document with examples and remediation guidance
- PortSwigger Web Security Academy - Interactive labs for SQL injection, authentication, and authorization
- JWT.io - Decode tokens, understand structure, see libraries for different languages

**Deep dives:**
- "The Web Application Hacker's Handbook" - Chapter 9 (Attacking Data Stores) for SQL injection techniques
- OWASP Testing Guide v4 - Testing for SQL Injection (detailed methodology)
- Auth0 JWT Handbook - Comprehensive guide to JWT security

**Historical context:**
- "How we hacked Facebook with OAuth2 and Chrome bugs" - Egor Homakov (2013)
- "Exploiting the Auth Token Length Oracle" - explains timing attacks on authentication
- Original JWT RFC 7519 - Understand the standard and its security considerations
